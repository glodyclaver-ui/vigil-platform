"""Tâches longues du collecteur : lots (import CSV, balayage), carte planifiée, boucles, sonde passive.

Mêmes règles que le reste du collecteur : chaque adresse est vérifiée avant d'être contactée,
tout ce que renvoie un équipement est nettoyé, rien n'est ajouté à l'inventaire sans validation humaine.
"""
import asyncio
import ipaddress
import json
import logging
import re

from sqlalchemy import select

from ..models import AccessProfile, Alert, Detection, Device, Discovery, ImportBatch, KnownMac, Setting, now_utc
from ..netguard import AddressRefused, check_address
from ..sanitize import clean
from . import probes
from .discovery import DiscoveryEngine
from .lldp import LOC_PORT, REM

log = logging.getLogger("vigil.collector")
STP_CHANGES = "1.3.6.1.2.1.17.2.4.0"
FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
PROBE_EVENTS = "reseau:probe:events"
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
NAME_OK = re.compile(r"[^A-Za-z0-9._-]+")
LOOP_DELTA = 3          # changements de topologie STP par relevé au-delà desquels on parle de boucle


def device_name(sys_name: str, ip: str) -> str:
    n = NAME_OK.sub("-", (sys_name or "").split(".")[0]).strip("-._")[:63]
    return n if n and n[0].isalnum() else f"equipement-{ip.replace('.', '-').replace(':', '-')}"


class ExtendedJobs:
    # ------------------------------------------------------------------ lots : CSV et balayage
    async def _finish_batch(self, batch_id: str, rows: list, status: str = "ready") -> None:
        async with self.sessions() as session:
            b = await session.get(ImportBatch, batch_id)
            if b is None:
                return
            b.rows, b.status, b.finished_at = rows, status, now_utc()
            await session.commit()
        await self.publish({"type": "batch", "id": batch_id, "status": status})

    async def job_batch_test(self, job: dict) -> dict:
        """Import CSV : teste chaque ligne retenue (8 à la fois) ; les autres sont laissées telles quelles."""
        async with self.sessions() as session:
            b = await session.get(ImportBatch, job["batch_id"])
            profile = await session.get(AccessProfile, b.profile_id) if b else None
            allowed = await self.allowed(session)
        if b is None or profile is None:
            return {"ok": False}
        rows = list(b.rows)
        sem = asyncio.Semaphore(8)

        async def one(row):
            if row["status"] != "pending":
                return
            async with sem:
                try:
                    check_address(row["ip"], allowed, self.own)          # plages relues : elles ont pu changer
                    t = await self.test_ip(row["ip"], profile)
                except AddressRefused as e:
                    row.update(status="refused", error=str(e))
                    return
                except Exception:
                    row.update(status="failed", error="Test en échec.")
                    return
            row["fingerprint"] = t.get("fingerprint", "")
            row["sys_name"] = t.get("snmp", {}).get("sys_name", "")
            row["sys_descr"] = t.get("snmp", {}).get("sys_descr", "")
            row["chassis"] = t.get("snmp", {}).get("chassis", "")
            row["suspicious"] = t.get("snmp", {}).get("suspicious", False)
            if t["ok"] and row["fingerprint"]:
                row["status"] = "ok"
                row["name"] = row["name"] or device_name(row["sys_name"], row["ip"])
            else:
                row["status"] = "failed"
                row["error"] = "SNMPv3 sans réponse." if not t["snmp"]["ok"] else "SSH par clé refusé ou empreinte absente."

        await asyncio.gather(*[one(r) for r in rows])
        await self._finish_batch(b.id, rows)
        return {"ok": True}

    async def job_sweep(self, job: dict) -> dict:
        """Balayage d'une plage : ping de chaque adresse (32 à la fois), puis identification des répondants."""
        async with self.sessions() as session:
            b = await session.get(ImportBatch, job["batch_id"])
            profile = await session.get(AccessProfile, b.profile_id) if b else None
            allowed = await self.allowed(session)
            known = {d.ip: d.name for d in (await session.execute(select(Device))).scalars()}
        if b is None or profile is None:
            return {"ok": False}
        net = ipaddress.ip_network(b.params["cidr"])
        hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
        sem = asyncio.Semaphore(32)
        rows: list[dict] = []
        done = {"n": 0}

        async def one(ip):
            try:
                check_address(ip, allowed, self.own)
            except AddressRefused:
                return
            async with sem:
                lat = await probes.ping(ip, timeout=1.0)
                done["n"] += 1
                if done["n"] % 32 == 0:
                    await self.redis.hset(f"reseau:batch:{b.id}", mapping={"scanned": done["n"], "total": len(hosts)})
                if lat is None:
                    return
                row = {"ip": ip, "latency_ms": lat, "name": "", "kind": "switch", "site": "", "criticality": "normale",
                       "status": "pending", "error": ""}
                if ip in known:
                    row.update(status="known", name=known[ip], error="Déjà dans l'inventaire.")
                else:
                    t = await self.test_ip(ip, profile)
                    snmp = t.get("snmp", {})
                    row.update(fingerprint=t.get("fingerprint", ""), sys_name=snmp.get("sys_name", ""), chassis=snmp.get("chassis", ""),
                               sys_descr=snmp.get("sys_descr", ""), suspicious=snmp.get("suspicious", False))
                    if t["ok"] and row["fingerprint"]:
                        row.update(status="ok", name=device_name(row["sys_name"], ip))
                    elif not snmp.get("ok"):
                        row.update(status="no_snmp", error="Répond au ping, mais pas en SNMPv3 avec ce profil (poste, imprimante ?).")
                    else:
                        row.update(status="failed", error="SSH par clé refusé ou empreinte absente.")
                rows.append(row)

        await asyncio.gather(*[one(ip) for ip in hosts])
        rows.sort(key=lambda r: ipaddress.ip_address(r["ip"]))
        await self.redis.hset(f"reseau:batch:{b.id}", mapping={"scanned": len(hosts), "total": len(hosts)})
        await self._finish_batch(b.id, rows)
        return {"ok": True}

    # ------------------------------------------------------------------ carte planifiée
    async def job_topology_refresh(self, job: dict | None = None) -> dict:
        """Instantané de la carte : relit LLDP/CDP de chaque équipement inscrit, sans contacter d'inconnu."""
        async with self.sessions() as session:
            devices = (await session.execute(select(Device, AccessProfile)
                                             .join(AccessProfile, Device.profile_id == AccessProfile.id))).all()
            if not devices:
                return {"ok": False}
            allowed = await self.allowed(session)
            known = {(d.chassis_id or f"ip:{d.ip}"): {"id": d.id, "ip": d.ip, "name": d.name} for d, _ in devices}
            real_chassis = {d.id: d.chassis_id for d, _ in devices if d.chassis_id}
        nodes, links, alias = {}, [], {}
        canon: dict[str, str] = {}            # équipement inscrit -> une seule clé, quel que soit le protocole
        for dev, prof in devices:
            if dev.state == "down":
                continue
            eng = DiscoveryEngine(self.snmp_for(prof), allowed, known, None, max_depth=1, max_nodes=self.s.discovery_max_nodes,
                                  concurrency=1, timeout=self.s.device_timeout_seconds + 2, own_addresses=self.own,
                                  fetch_fingerprints=False)
            try:
                res = await eng.run({"id": dev.id, "ip": dev.ip, "name": dev.name, "chassis": dev.chassis_id})
            except Exception as e:
                log.info("Carte : %s non relu (%s)", dev.name, type(e).__name__)
                continue
            for n in res["nodes"]:
                if n["status"] == "seed":
                    n["status"] = "known"
                if n.get("device_id"):
                    key = canon.setdefault(n["device_id"], real_chassis.get(n["device_id"]) or n["chassis"])
                    alias[n["chassis"]] = key
                    n["chassis"] = key
                prev = nodes.get(n["chassis"])
                if prev is None or prev["status"] != "known":
                    nodes[n["chassis"]] = n
            links += res["links"]
        for link in links:
            link["from"] = alias.get(link["from"], link["from"])
            link["to"] = alias.get(link["to"], link["to"])
        for k in known:
            d = known[k]
            if d["id"] in canon:
                continue
            nodes.setdefault(k, {"chassis": k, "name": d["name"], "ip": d["ip"], "descr": "", "status": "known", "depth": 0,
                                 "via": {}, "fingerprint": "", "suspicious": False, "device_id": d["id"], "reason": "",
                                 "protocol": "lldp"})
        stats = {}
        for n in nodes.values():
            stats[n["status"]] = stats.get(n["status"], 0) + 1
        async with self.sessions() as session:
            seed = devices[0][0]
            snap = Discovery(seed_device_id=seed.id, depth=0, status="done", requested_by="planifié",
                             result={"nodes": list(nodes.values()), "links": links, "stats": stats, "truncated": False},
                             finished_at=now_utc())
            session.add(snap)
            await session.commit()
            await self.publish({"type": "topology", "id": snap.id})
        return {"ok": True}

    # ------------------------------------------------------------------ boucles (STP)
    async def check_loop(self, session, dev: Device, cur) -> None:
        """cur : compteur dot1dStpTopChanges lu pendant le relevé (None si absent)."""
        if dev.kind != "switch" or not isinstance(cur, int):
            return
        key = f"c:{dev.id}"
        prev = await self.redis.hget(key, "stp")
        quiet = int(await self.redis.hget(key, "stp_quiet") or 0)
        await self.redis.hset(key, "stp", cur)
        if prev is None:
            return
        delta = cur - int(prev)
        opened = (await session.execute(select(Alert).where(Alert.device_id == dev.id, Alert.kind == "loop",
                                                            Alert.closed_at.is_(None)))).scalars().first()
        if delta >= LOOP_DELTA and opened is None:
            msg = f"Boucle probable sur {dev.name} : {delta} changements de topologie STP en un relevé"
            session.add(Alert(device_id=dev.id, kind="loop", severity="crit", message=msg[:255]))
            await self.redis.hset(key, "stp_quiet", 0)
            await self.publish({"type": "alert", "device": dev.id, "kind": "loop", "severity": "crit", "message": msg})
            await self.notifier.send(msg, f"Équipement : {dev.name} ({dev.ip})\nCherchez un câble branché entre deux prises "
                                          "du même switch ou deux switchs reliés deux fois.")
        elif opened is not None:
            quiet = quiet + 1 if delta == 0 else 0
            await self.redis.hset(key, "stp_quiet", quiet)
            if quiet >= 3:
                opened.closed_at = now_utc()
                msg = f"Plus de boucle sur {dev.name} (topologie STP stable)"
                await self.publish({"type": "alert_closed", "device": dev.id, "kind": "loop", "message": msg})
                await self.notifier.send(msg, f"Équipement : {dev.name} ({dev.ip})")

    # ------------------------------------------------------------------ sonde passive
    async def locate_mac(self, mac: str) -> tuple[str, str]:
        """Trouve le switch et la prise d'un appareil : table MAC (BRIDGE-MIB), en écartant les liens entre switchs."""
        dec = ".".join(str(int(x, 16)) for x in mac.split(":"))
        async with self.sessions() as session:
            rows = (await session.execute(select(Device, AccessProfile).join(AccessProfile, Device.profile_id == AccessProfile.id)
                                          .where(Device.kind == "switch", Device.state != "down"))).all()
        for dev, prof in rows:
            client = self.snmp_for(prof)
            try:
                got = await self._get_retry(client, dev.ip, f"{FDB_PORT}.{dec}")
                port = got.get(f"{FDB_PORT}.{dec}")
                if not isinstance(port, int):
                    continue
                rem = await asyncio.wait_for(client.walk(dev.ip, REM + ".5"), self.s.device_timeout_seconds)
                uplinks = {oid.split(".")[-2] for oid, _ in rem}
                if str(port) in uplinks:
                    continue                           # appris via un autre switch : ce n'est pas sa prise
                name = await asyncio.wait_for(client.get(dev.ip, [f"{LOC_PORT}.{port}"]), self.s.device_timeout_seconds)
                return dev.name, clean(name.get(f"{LOC_PORT}.{port}", b""), 64)[0] or f"port {port}"
            except Exception as e:
                log.info("Localisation : %s non interrogé (%s)", dev.name, type(e).__name__)
                continue
        return "", ""

    async def _get_retry(self, client, ip: str, oid: str, attempts: int = 2) -> dict:
        """Une réponse UDP perdue ne doit pas faire perdre la localisation : deux essais."""
        for i in range(attempts):
            try:
                return await asyncio.wait_for(client.get(ip, [oid]), self.s.device_timeout_seconds)
            except Exception:
                if i == attempts - 1:
                    raise
                await asyncio.sleep(0.3)
        return {}

    async def resolve_inventoried(self, session, inventory: dict[str, str]) -> None:
        """Un appareil signalé « nouveau » puis ajouté à l'inventaire n'est plus un inconnu."""
        if not inventory:
            return
        rows = (await session.execute(select(Detection).where(Detection.kind == "new_device", Detection.status == "open",
                                                              Detection.ip.in_(list(inventory))))).scalars().all()
        for d in rows:
            d.status, d.handled_by = "known", "inventaire"
            if await session.get(KnownMac, d.mac) is None:
                session.add(KnownMac(mac=d.mac, ip=d.ip, label=inventory[d.ip], approved_by="inventaire"))
        if rows:
            await session.commit()

    async def dhcp_servers(self, session) -> set[str]:
        row = await session.get(Setting, "dhcp_servers")
        return set((row.value or {}).get("servers", [])) if row else set()

    async def handle_probe_event(self, raw: str) -> None:
        try:
            ev = json.loads(raw)
        except ValueError:
            return
        kind = ev.get("kind")
        mac = str(ev.get("mac", "")).lower()
        ip = str(ev.get("ip", ""))[:45]
        if kind not in ("new_device", "arp_spoof", "rogue_dhcp") or not MAC.match(mac):
            return
        async with self.sessions() as session:
            inv = {d.ip: d.name for d in (await session.execute(select(Device))).scalars()}
            if kind == "new_device":
                if await session.get(KnownMac, mac):
                    return
                if ip in inv or ip in self.own:        # inventaire ou composant de Vigil : connu d'office
                    session.add(KnownMac(mac=mac, label=inv.get(ip, "Vigil"), ip=ip, approved_by="inventaire"))
                    await session.commit()
                    return
                summary = f"Nouvel appareil {mac} ({ip or 'sans adresse'})"
                severity, advice = "min", "Vérifiez qu'il est attendu ; sinon, désactivez la prise. Marquez-le « connu » s'il l'est."
            elif kind == "arp_spoof":
                victim = inv.get(ip, ip)
                summary = f"Usurpation ARP : {mac} se fait passer pour {victim}"
                severity = "crit" if ip in inv else "maj"
                advice = "Débranchez l'appareil désigné ; activez Dynamic ARP Inspection sur le VLAN."
            else:
                server = str(ev.get("server", ip))[:45]
                if server in await self.dhcp_servers(session):
                    return
                ip = server
                summary = f"Serveur DHCP pirate : {server} ({mac}) distribue des adresses"
                severity = "crit"
                advice = "Débranchez l'appareil (souvent une box ou un routeur personnel) ; activez DHCP snooping."
            same = (await session.execute(select(Detection).where(Detection.kind == kind, Detection.mac == mac,
                                                                  Detection.status != "known"))).scalars().first()
            if same is not None:
                same.count += 1
                same.last_seen = now_utc()
                await session.commit()
                return
            switch, port = await self.locate_mac(mac)
            details = {k: clean(str(v), 64)[0] for k, v in ev.items() if k in ("old_mac", "server", "offered", "gateway")}
            det = Detection(kind=kind, severity=severity, mac=mac, ip=ip, summary=summary[:255], advice=advice,
                            details=details, switch=switch, port=port)
            session.add(det)
            await session.commit()
            where = f"{switch}, prise {port}" if switch else "emplacement inconnu"
            await self.publish({"type": "detection", "id": det.id, "kind": kind, "severity": severity, "summary": summary,
                                "where": where})
            if severity in ("crit", "maj"):
                await self.notifier.send(summary, f"Où : {where}\nQue faire : {advice}")

    async def probe_loop(self) -> None:
        while True:
            item = await self.redis.blpop([PROBE_EVENTS], timeout=2)
            if item:
                try:
                    await self.handle_probe_event(item[1])
                except Exception:
                    log.exception("Événement de sonde en échec")
