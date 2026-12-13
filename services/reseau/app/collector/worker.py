"""Collecteur : le SEUL composant qui parle aux équipements (docs/DECISIONS.md, D2).

- relève chaque équipement toutes les quelques secondes (ping, compteurs SNMPv3) ;
- ouvre et ferme les alertes, envoie les notifications ;
- exécute les tâches demandées par l'API (test de connexion, clé SSH d'un profil, découverte).
Il est seul à détenir la clé privée du coffre.
"""
import asyncio
import json
import logging
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from ..models import AccessProfile, Alert, Device, Discovery, Setting, now_utc
from ..netguard import AddressRefused, check_address, parse_ranges
from ..sanitize import chassis_id, clean
from ..vault import VaultReader
from . import probes
from .discovery import DiscoveryEngine
from .backup import BackupJobs
from .extended import STP_CHANGES, ExtendedJobs
from .rules import Health, evaluate, rate_bps
from .snmp import SnmpClient, SnmpCredentials

log = logging.getLogger("vigil.collector")
IF_IN, IF_OUT, IF_NAME = "1.3.6.1.2.1.31.1.1.1.6", "1.3.6.1.2.1.31.1.1.1.10", "1.3.6.1.2.1.31.1.1.1.1"
SYS = {"name": "1.3.6.1.2.1.1.5.0", "descr": "1.3.6.1.2.1.1.1.0", "uptime": "1.3.6.1.2.1.1.3.0"}
LIVE_CHANNEL = "reseau:live"
JOBS = "reseau:jobs"


class Collector(ExtendedJobs, BackupJobs):
    def __init__(self, settings, sessions, redis, notifier, own_addresses=frozenset()):
        self.s, self.sessions, self.redis, self.notifier = settings, sessions, redis, notifier
        self.vault = VaultReader(settings.vault_private_key_pem_b64)
        self.own = own_addresses
        self._snmp: dict[str, tuple[str, SnmpClient]] = {}

    # ------------------------------------------------------------------ outils
    def snmp_for(self, profile: AccessProfile) -> SnmpClient:
        stamp = profile.snmp_secret.hex()[:16]
        cached = self._snmp.get(profile.id)
        if cached and cached[0] == stamp:
            return cached[1]
        sec = self.vault.open(profile.snmp_secret, f"profile:{profile.id}:snmp")
        client = SnmpClient(SnmpCredentials(profile.snmp_user, sec["auth"], sec["priv"], profile.snmp_auth_proto,
                                            profile.snmp_priv_proto), timeout=min(2.0, self.s.device_timeout_seconds), retries=0)
        self._snmp[profile.id] = (stamp, client)
        return client

    async def allowed(self, session) -> list:
        row = await session.get(Setting, "allowed_ranges")
        return parse_ranges((row.value or {}).get("ranges", []) if row else [])

    async def publish(self, event: dict) -> None:
        await self.redis.publish(LIVE_CHANNEL, json.dumps(event, separators=(",", ":")))

    # ------------------------------------------------------------------ supervision
    async def poll_device(self, dev: Device, profile: AccessProfile, allowed: list) -> list:
        try:
            check_address(dev.ip, allowed, self.own)
        except AddressRefused:
            return []                                   # la plage a été retirée : on n'interroge plus
        latency = await probes.ping(dev.ip, timeout=1.0)
        rx = tx = None
        snmp_ok = False
        try:
            client = self.snmp_for(profile)
            ins = await asyncio.wait_for(client.walk(dev.ip, IF_IN, 64), self.s.device_timeout_seconds)
            outs = await asyncio.wait_for(client.walk(dev.ip, IF_OUT, 64), self.s.device_timeout_seconds)
            snmp_ok = True
            now = time.time()
            cur_in, cur_out = sum(v for _, v in ins if isinstance(v, int)), sum(v for _, v in outs if isinstance(v, int))
            prev = await self.redis.hgetall(f"c:{dev.id}")
            if prev:
                dt = now - float(prev["ts"])
                rx = rate_bps(int(prev["in"]), cur_in, dt)
                tx = rate_bps(int(prev["out"]), cur_out, dt)
            await self.redis.hset(f"c:{dev.id}", mapping={"ts": now, "in": cur_in, "out": cur_out})
            if dev.kind == "switch":                    # compteur STP : détection de boucle
                try:
                    got = await asyncio.wait_for(client.get(dev.ip, [STP_CHANGES]), self.s.device_timeout_seconds)
                    dev._stp = got.get(STP_CHANGES)
                except Exception:
                    dev._stp = None
            if not dev.sys_descr:                       # description lue une fois, nettoyée (donnée non fiable)
                got = await asyncio.wait_for(client.get(dev.ip, [SYS["descr"]]), self.s.device_timeout_seconds)
                raw = got.get(SYS["descr"], b"")
                dev.sys_descr = clean(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw), 160)[0]
        except Exception:
            snmp_ok = False
        reachable = latency is not None or snmp_ok
        health, events = evaluate(Health(dev.failures, dev.slow_polls, dev.state), reachable, latency,
                                  down_after=self.s.down_after_failures, latency_limit=self.s.latency_alert_ms, name=dev.name)
        dev.failures, dev.slow_polls, dev.state = health.failures, health.slow_polls, health.state
        dev.latency_ms = latency
        if reachable:
            dev.last_seen = now_utc()
        point = {"t": int(time.time()), "lat": latency, "rx": rx, "tx": tx}
        key = f"m:{dev.id}"
        await self.redis.rpush(key, json.dumps(point))
        await self.redis.ltrim(key, -self.s.metrics_points, -1)
        await self.publish({"type": "metrics", "device": dev.id, "state": dev.state, **point})
        return events

    async def poll_once(self) -> None:
        async with self.sessions() as session:
            allowed = await self.allowed(session)
            rows = (await session.execute(select(Device, AccessProfile).join(AccessProfile, Device.profile_id == AccessProfile.id))).all()
            sem = asyncio.Semaphore(10)
            ips = [d.ip for d, _ in rows]                 # liste surveillée par la sonde (veille ARP)
            await self.resolve_inventoried(session, {d.ip: d.name for d, _ in rows})
            await self.redis.delete("reseau:probe:watch")
            if ips:
                await self.redis.sadd("reseau:probe:watch", *ips)

            async def one(dev, prof):
                async with sem:
                    return dev, await self.poll_device(dev, prof, allowed)

            results = await asyncio.gather(*[one(d, p) for d, p in rows], return_exceptions=True)
            for res in results:
                if isinstance(res, BaseException):
                    log.warning("Relevé en échec : %s", type(res).__name__)
                    continue
                dev, events = res
                for ev in events:
                    await self.apply_event(session, dev, ev)
                await self.check_loop(session, dev, getattr(dev, "_stp", None))
            await session.commit()

    async def apply_event(self, session, dev: Device, ev) -> None:
        if ev.kind == "open":
            session.add(Alert(device_id=dev.id, kind=ev.alert, severity=ev.severity, message=ev.message[:255]))
            await self.publish({"type": "alert", "device": dev.id, "kind": ev.alert, "severity": ev.severity, "message": ev.message})
            await self.notifier.send(ev.message, f"Équipement : {dev.name} ({dev.ip})\nGravité : {ev.severity}")
        else:
            opened = (await session.execute(select(Alert).where(Alert.device_id == dev.id, Alert.kind == ev.alert,
                                                                Alert.closed_at.is_(None)))).scalars().all()
            for a in opened:
                a.closed_at = now_utc()
            await self.publish({"type": "alert_closed", "device": dev.id, "kind": ev.alert, "message": ev.message})
            await self.notifier.send(ev.message, f"Équipement : {dev.name} ({dev.ip})")

    # ------------------------------------------------------------------ tâches
    async def job_test(self, job: dict) -> dict:
        async with self.sessions() as session:
            allowed = await self.allowed(session)
            profile = await session.get(AccessProfile, job["profile_id"])
        try:
            ip = check_address(job["ip"], allowed, self.own)
        except AddressRefused as e:
            return {"ok": False, "error": str(e)}
        if profile is None:
            return {"ok": False, "error": "Profil introuvable."}
        out = await self.test_ip(ip, profile)
        # gardé 10 minutes : l'API n'enregistre un équipement que si ce test a réussi
        await self.redis.set(f"reseau:test:{ip}", json.dumps(out), ex=self.s.test_result_ttl_seconds)
        return out

    async def test_ip(self, ip: str, profile: AccessProfile) -> dict:
        """Ping, SNMPv3, empreinte SSH puis connexion par clé épinglée. Adresse déjà vérifiée par l'appelant."""
        out = {"ip": ip, "ping": {"ok": False}, "snmp": {"ok": False}, "ssh": {"ok": False}, "fingerprint": ""}
        lat = await probes.ping(ip, timeout=1.5)
        out["ping"] = {"ok": lat is not None, "latency_ms": lat}
        try:
            vals = await asyncio.wait_for(self.snmp_for(profile).get(ip, list(SYS.values()) + ["1.0.8802.1.1.2.1.3.2.0"]),
                                          self.s.device_timeout_seconds)
            name, s1 = clean(vals.get(SYS["name"]), 63)
            descr, s2 = clean(vals.get(SYS["descr"]), 160)
            out["snmp"] = {"ok": True, "sys_name": name, "sys_descr": descr, "suspicious": s1 or s2,
                           "chassis": chassis_id(vals.get("1.0.8802.1.1.2.1.3.2.0", b""))}
        except Exception:
            out["snmp"] = {"ok": False, "error": "Pas de réponse SNMPv3 authentifiée et chiffrée."}
        fp = await probes.ssh_host_fingerprint(ip)
        if fp:
            out["fingerprint"] = fp[1]
            out["ssh"]["algorithm"] = fp[0]
            if profile.ssh_key_secret:
                try:
                    key = self.vault.open(profile.ssh_key_secret, f"profile:{profile.id}:ssh")["private_key"]
                    text = await probes.ssh_run(ip, profile.ssh_user, key, fp[1], "show version")
                    out["ssh"] = {"ok": True, "algorithm": fp[0], "banner": clean(text, 120)[0]}
                except Exception:
                    out["ssh"] = {"ok": False, "algorithm": fp[0], "error": "Connexion par clé refusée."}
        out["ok"] = out["snmp"]["ok"] and (out["ssh"]["ok"] or not profile.ssh_key_secret)
        return out

    async def job_genkey(self, job: dict) -> dict:
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode()
        pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        async with self.sessions() as session:
            prof = await session.get(AccessProfile, job["profile_id"])
            if prof is None:
                return {"ok": False}
            if job.get("write"):          # compte de modification : clé distincte, contexte distinct
                prof.ssh_write_key_secret = self.vault.seal({"private_key": pem}, f"profile:{prof.id}:ssh-write")
                prof.ssh_write_public_key = f"{pub} vigil-modification-{prof.name}"[:500]
                await session.commit()
                return {"ok": True, "public_key": prof.ssh_write_public_key}
            prof.ssh_key_secret = self.vault.seal({"private_key": pem}, f"profile:{prof.id}:ssh")
            prof.ssh_public_key = f"{pub} vigil-{prof.name}"[:500]
            await session.commit()
            return {"ok": True, "public_key": prof.ssh_public_key}

    async def job_discover(self, job: dict) -> dict:
        did = job["discovery_id"]
        async with self.sessions() as session:
            disc = await session.get(Discovery, did)
            seed = await session.get(Device, disc.seed_device_id) if disc else None
            if disc is None or seed is None:
                return {"ok": False}
            profile = await session.get(AccessProfile, seed.profile_id)
            allowed = await self.allowed(session)
            known = {}
            for d in (await session.execute(select(Device))).scalars():
                known[d.chassis_id or f"ip:{d.ip}"] = {"id": d.id, "ip": d.ip, "name": d.name}
            disc.status = "running"
            await session.commit()
            cancel_key = f"reseau:discovery:{did}:cancel"
            flag = {"cancel": False}

            async def progress(depth, count):
                await self.redis.hset(f"reseau:discovery:{did}", mapping={"depth": depth, "nodes": count})
                await self.publish({"type": "discovery", "id": did, "depth": depth, "nodes": count})
                flag["cancel"] = bool(await self.redis.exists(cancel_key))

            def on_progress(depth, count):
                asyncio.get_running_loop().create_task(progress(depth, count))

            engine = DiscoveryEngine(self.snmp_for(profile), allowed, known, probes.ssh_host_fingerprint,
                                     max_depth=min(disc.depth, self.s.discovery_max_depth), max_nodes=self.s.discovery_max_nodes,
                                     concurrency=self.s.discovery_concurrency, timeout=self.s.device_timeout_seconds + 2,
                                     own_addresses=self.own, on_progress=on_progress, cancelled=lambda: flag["cancel"])
            try:
                result = await engine.run({"id": seed.id, "ip": seed.ip, "name": seed.name, "chassis": seed.chassis_id})
                disc.status = "cancelled" if flag["cancel"] else "done"
                disc.result = result
            except Exception:
                log.exception("Découverte en échec")
                disc.status = "failed"
            disc.finished_at = now_utc()
            await session.commit()
            await self.publish({"type": "discovery", "id": did, "status": disc.status})
            return {"ok": disc.status == "done"}

    async def handle(self, raw: str) -> None:
        job = json.loads(raw)
        handler = {"test": self.job_test, "genkey": self.job_genkey, "discover": self.job_discover,
                   "batch_test": self.job_batch_test, "sweep": self.job_sweep,
                   "topology": self.job_topology_refresh, "backup": self.job_backup, "restore": self.job_restore,
                   "deploy": self.job_deploy}.get(job.get("kind"))
        if handler is None:
            return
        try:
            result = await handler(job)
        except Exception:
            log.exception("Tâche %s en échec", job.get("kind"))
            result = {"ok": False, "error": "Erreur du collecteur."}
        await self.redis.set(f"reseau:job:{job['job_id']}", json.dumps(result), ex=600)
        await self.redis.publish(f"reseau:job:{job['job_id']}", "done")

    async def run(self) -> None:
        async def poll_loop():
            while True:
                t0 = time.monotonic()
                try:
                    await self.poll_once()
                except Exception:
                    log.exception("Cycle de relevé en échec")
                await asyncio.sleep(max(0.5, self.s.poll_interval_seconds - (time.monotonic() - t0)))

        async def job_loop():
            while True:
                item = await self.redis.blpop([JOBS], timeout=2)
                if item:
                    asyncio.create_task(self.handle(item[1]))

        async def topology_loop():
            await asyncio.sleep(20)
            while True:
                try:
                    await self.job_topology_refresh()
                except Exception:
                    log.exception("Instantané de carte en échec")
                await asyncio.sleep(self.s.topology_refresh_minutes * 60)

        await asyncio.gather(poll_loop(), job_loop(), topology_loop(), self.probe_loop(), self.backup_loop())
