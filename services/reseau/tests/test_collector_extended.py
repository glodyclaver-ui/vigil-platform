"""Collecteur : traitement des événements de la sonde, localisation par la table MAC, boucles STP."""
import json

from sqlalchemy import select

from app.collector.worker import Collector
from app.models import Alert, Detection, Device, KnownMac, Setting


class FakeNotifier:
    def __init__(self):
        self.sent = []

    async def send(self, title, body):
        self.sent.append((title, body))


class FakeSwitch:
    """sw-coeur : la MAC de l'intrus apparaît sur Gi1/0/2 (lien vers sw-etage-2, port avec voisin LLDP) ;
    sw-coeur n'est donc pas sa prise. Prise réelle sur sw-etage-2 : Gi1/0/17 (port 2, sans voisin)."""
    async def get(self, ip, oids):
        oid = oids[0]
        if oid.startswith("1.3.6.1.2.1.17.4.3.1.2."):
            return {oid: 2}
        if oid.endswith(".2") and oid.startswith("1.0.8802.1.1.2.1.3.7.1.4"):
            return {oid: b"Gi1/0/17" if ip == "10.99.0.14" else b"Gi1/0/2"}
        return {}

    async def walk(self, ip, base):
        if ip == "10.99.0.12":
            return [(f"{base}.0.2.1", b"52:54:00:99:00:14")]   # voisin LLDP sur le port 2
        return []


async def make(env):
    notif = FakeNotifier()
    c = Collector(env.settings, env.svc.sessions, env.redis, notif, frozenset({"10.99.0.10"}))
    c.snmp_for = lambda prof: FakeSwitch()
    async with env.svc.sessions() as s:
        s.add(Device(id="d2", name="sw-etage-2", ip="10.99.0.14", profile_id="p1", state="up"))
        s.add(Device(id="d3", name="routeur-core", ip="10.99.0.11", kind="routeur", profile_id="p1", state="up"))
        await s.commit()
    return c, notif


async def test_probe_events_inventory_new_spoof_dhcp(env):
    c, notif = await make(env)
    await c.handle_probe_event(json.dumps({"kind": "new_device", "mac": "52:54:00:99:00:11", "ip": "10.99.0.11"}))
    await c.handle_probe_event(json.dumps({"kind": "new_device", "mac": "02:42:0a:63:00:0a", "ip": "10.99.0.10"}))
    async with env.svc.sessions() as s:
        assert (await s.get(KnownMac, "52:54:00:99:00:11")).label == "routeur-core"
        assert (await s.get(KnownMac, "02:42:0a:63:00:0a")).label == "Vigil"
        assert (await s.execute(select(Detection))).first() is None          # rien à signaler
    await c.handle_probe_event(json.dumps({"kind": "arp_spoof", "mac": "02:42:0a:63:00:66", "ip": "10.99.0.11",
                                           "old_mac": "52:54:00:99:00:11"}))
    await c.handle_probe_event(json.dumps({"kind": "arp_spoof", "mac": "02:42:0a:63:00:66", "ip": "10.99.0.11"}))
    async with env.svc.sessions() as s:
        d = (await s.execute(select(Detection))).scalars().one()
    assert d.severity == "crit" and "routeur-core" in d.summary and d.count == 2
    assert d.switch == "sw-etage-2" and d.port == "Gi1/0/17"                 # localisé sur la bonne prise
    assert len(notif.sent) == 1 and "sw-etage-2, prise Gi1/0/17" in notif.sent[0][1]
    # DHCP : un serveur déclaré n'est pas signalé, un autre l'est
    async with env.svc.sessions() as s:
        s.add(Setting(key="dhcp_servers", value={"servers": ["10.99.0.1"]}))
        await s.commit()
    await c.handle_probe_event(json.dumps({"kind": "rogue_dhcp", "mac": "52:54:00:99:00:01", "ip": "10.99.0.1", "server": "10.99.0.1"}))
    await c.handle_probe_event(json.dumps({"kind": "rogue_dhcp", "mac": "02:42:0a:63:00:66", "ip": "10.99.0.102",
                                           "server": "10.99.0.102", "offered": "10.99.0.150"}))
    async with env.svc.sessions() as s:
        kinds = [x.kind for x in (await s.execute(select(Detection))).scalars()]
    assert kinds.count("rogue_dhcp") == 1
    # événements invalides ignorés
    for bad in ("pas du json", json.dumps({"kind": "rm -rf", "mac": "x"}), json.dumps({"kind": "new_device", "mac": "<script>"})):
        await c.handle_probe_event(bad)


async def test_loop_alert_opens_and_closes(env):
    c, notif = await make(env)
    async with env.svc.sessions() as s:
        dev = await s.get(Device, "d1")
        for value in (3, 3, 9, 15):
            await c.check_loop(s, dev, value)
        await s.commit()
        alerts = (await s.execute(select(Alert).where(Alert.kind == "loop"))).scalars().all()
        assert len(alerts) == 1 and alerts[0].closed_at is None and "Boucle" in alerts[0].message
        for value in (15, 15, 15):
            await c.check_loop(s, dev, value)
        await s.commit()
        assert (await s.get(Alert, alerts[0].id)).closed_at is not None
    assert [t for t, _ in notif.sent][-1].startswith("Plus de boucle")


async def test_inventoried_device_closes_new_device_detection(env):
    c, _ = await make(env)
    await c.handle_probe_event(json.dumps({"kind": "new_device", "mac": "52:54:00:99:00:16", "ip": "10.99.0.16"}))
    async with env.svc.sessions() as s:
        assert (await s.execute(select(Detection))).scalars().one().status == "open"
        await c.resolve_inventoried(s, {"10.99.0.16": "sw-ancien"})
        d = (await s.execute(select(Detection))).scalars().one()
        assert d.status == "known" and d.handled_by == "inventaire"
        assert (await s.get(KnownMac, "52:54:00:99:00:16")).label == "sw-ancien"


async def test_snmp_client_recovers_after_device_reboot():
    """Le moteur SNMP est recréé après un échec (équipement redémarré : nouvelle identité SNMPv3)."""
    from app.collector.snmp import SnmpClient, SnmpCredentials, SnmpError
    c = SnmpClient(SnmpCredentials("u", "a" * 12, "p" * 12))
    first = c.engine
    calls = []

    async def flaky(host, oids):
        calls.append(c.engine)
        if len(calls) == 1:
            raise SnmpError("unknownEngineID")
        return {"ok": 1}

    c._get = flaky
    assert await c.get("10.99.0.14", ["1.3"]) == {"ok": 1}
    assert calls[0] is first and calls[1] is not first
