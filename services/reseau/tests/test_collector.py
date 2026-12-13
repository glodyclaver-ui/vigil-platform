"""Collecteur : coffre, garde-fous réseau, nettoyage, LLDP, règles d'alerte, découverte, notifications."""
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app.collector.discovery import DiscoveryEngine
from app.collector.lldp import parse
from app.collector.notify import Notifier
from app.collector.rules import Health, evaluate, rate_bps
from app.config import Settings
from app.netguard import AddressRefused, check_address, parse_ranges
from app.sanitize import clean
from app.vault import VaultError, VaultReader, VaultWriter
from tests.conftest import b64pem

ALLOWED = parse_ranges(["10.99.0.0/24"])


def test_vault_roundtrip_context_binding_and_tampering():
    k = X25519PrivateKey.generate()
    w, r = VaultWriter(b64pem(k, False)), VaultReader(b64pem(k, True))
    blob = w.seal({"auth": "secret"}, "profile:1:snmp")
    assert r.open(blob, "profile:1:snmp") == {"auth": "secret"}
    with pytest.raises(VaultError):
        r.open(blob, "profile:2:snmp")
    with pytest.raises(VaultError):
        r.open(blob[:-1] + bytes([blob[-1] ^ 1]), "profile:1:snmp")
    other = VaultReader(b64pem(X25519PrivateKey.generate(), True))
    with pytest.raises(VaultError):
        other.open(blob, "profile:1:snmp")


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "224.0.0.1", "8.8.8.8", "172.16.5.2", "pas-une-ip", "::1"])
def test_netguard_refuses(ip):
    with pytest.raises(AddressRefused):
        check_address(ip, ALLOWED)


def test_netguard_accepts_and_refuses_itself():
    assert check_address("10.99.0.12", ALLOWED) == "10.99.0.12"
    with pytest.raises(AddressRefused):
        check_address("10.99.0.10", ALLOWED, frozenset({"10.99.0.10"}))
    for bad in (["0.0.0.0/0"], ["10.0.0.0/8"], ["10.0.0.0/15"], ["127.0.0.0/24"]):
        with pytest.raises(AddressRefused):
            parse_ranges(bad)


def test_sanitize_marks_code_and_strips_controls():
    text, sus = clean("<img src=x onerror=alert(1)> AP-515\x00\x1b[31m")
    assert sus and "\x00" not in text and "\x1b" not in text
    assert clean("sw-etage-1") == ("sw-etage-1", False)
    assert len(clean("a" * 500, 64)[0]) == 64


LAB_ROWS = [
    ("1.0.8802.1.1.2.1.3.7.1.4.1", b"Gi1/0/1"), ("1.0.8802.1.1.2.1.3.7.1.4.2", b"Gi1/0/2"),
    ("1.0.8802.1.1.2.1.4.1.1.5.0.1.1", b"52:54:00:99:00:13"), ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", b"Gi1/0/48"),
    ("1.0.8802.1.1.2.1.4.1.1.9.0.1.1", b"sw-etage-1"), ("1.0.8802.1.1.2.1.4.1.1.10.0.1.1", b"Cisco IOS XE"),
    ("1.0.8802.1.1.2.1.4.1.1.5.0.2.1", bytes.fromhex("3c52824a107e")), ("1.0.8802.1.1.2.1.4.1.1.7.0.2.1", b"eth0"),
    ("1.0.8802.1.1.2.1.4.1.1.9.0.2.1", b"ap-hall"), ("1.0.8802.1.1.2.1.4.1.1.10.0.2.1", b"<script>x</script>"),
    ("1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.4.10.99.0.13", 2),
]


def test_lldp_parse_neighbors_mgmt_and_binary_chassis():
    n = parse(LAB_ROWS)
    assert [x.name for x in n] == ["sw-etage-1", "ap-hall"]
    assert n[0].mgmt_ip == "10.99.0.13" and n[0].local_port == "Gi1/0/1" and n[0].port == "Gi1/0/48"
    assert n[1].chassis == "3c:52:82:4a:10:7e" and n[1].mgmt_ip is None and n[1].suspicious


def test_rates_handle_wrap_and_reboot():
    assert rate_bps(1000, 2000, 1.0) == 8000.0
    assert rate_bps(2 ** 64 - 100, 100, 1.0) == 1600.0
    assert rate_bps(5_000_000, 10, 1.0) is None          # redémarrage : relevé ignoré
    assert rate_bps(None, 10, 1.0) is None


def test_down_after_three_misses_then_recovery_and_latency():
    h, ev = Health(0, 0, "up"), []
    for _ in range(2):
        h, ev = evaluate(h, False, None, down_after=3, latency_limit=100, name="sw")
        assert not ev and h.state == "up"
    h, ev = evaluate(h, False, None, down_after=3, latency_limit=100, name="sw")
    assert h.state == "down" and ev[0].kind == "open" and ev[0].alert == "down"
    h, ev = evaluate(h, False, None, down_after=3, latency_limit=100, name="sw")
    assert not ev                                         # pas d'alerte en double
    h, ev = evaluate(h, True, 2.0, down_after=3, latency_limit=100, name="sw")
    assert h.state == "up" and ev[0].kind == "close"
    for i in range(3):
        h, ev = evaluate(h, True, 250.0, down_after=3, latency_limit=100, name="sw")
    assert ev[0].alert == "latency" and ev[0].kind == "open"
    h, ev = evaluate(h, True, 3.0, down_after=3, latency_limit=100, name="sw")
    assert ev[0].alert == "latency" and ev[0].kind == "close"


class FakeSnmp:
    """Topologie du labo : coeur -> étage-1 (-> ap sans adresse) / étage-2 (-> sw-labo hors plage) / étage-3."""

    def __init__(self):
        self.asked: list[str] = []
        self.lldp = {
            "10.99.0.12": ("52:54:00:99:00:12", [("Gi1/0/1", "52:54:00:99:00:13", "Gi1/0/48", "sw-etage-1", "10.99.0.13"),
                                                 ("Gi1/0/2", "52:54:00:99:00:14", "Gi1/0/48", "sw-etage-2", "10.99.0.14"),
                                                 ("Gi1/0/3", "52:54:00:99:00:15", "Gi1/0/48", "sw-etage-3", "10.99.0.15")]),
            "10.99.0.13": ("52:54:00:99:00:13", [("Gi1/0/48", "52:54:00:99:00:12", "Gi1/0/1", "sw-coeur", "10.99.0.12"),
                                                 ("Gi1/0/22", "3c:52:82:4a:10:7e", "eth0", "ap-hall", "")]),
            "10.99.0.14": ("52:54:00:99:00:14", [("Gi1/0/48", "52:54:00:99:00:12", "Gi1/0/2", "sw-coeur", "10.99.0.12"),
                                                 ("Gi1/0/40", "aa:bb:cc:dd:ee:ff", "Gi0/1", "sw-labo", "172.16.5.2")]),
            "10.99.0.15": ("52:54:00:99:00:15", [("Gi1/0/48", "52:54:00:99:00:12", "Gi1/0/3", "sw-coeur", "10.99.0.12")]),
        }

    async def walk(self, ip, base):
        self.asked.append(ip)
        _, neigh = self.lldp[ip]
        rows = []
        for i, (lp, ch, rp, name, mgmt) in enumerate(neigh, 1):
            if base.endswith("3.7.1.4"):
                rows.append((f"{base}.{i}", lp.encode()))
            elif base.endswith("4.1.1"):
                rows += [(f"{base}.5.0.{i}.1", ch.encode()), (f"{base}.7.0.{i}.1", rp.encode()), (f"{base}.9.0.{i}.1", name.encode())]
            elif base.endswith("4.2.1") and mgmt:
                rows.append((f"{base}.3.0.{i}.1.1.4.{mgmt}", 2))
        return rows

    async def get(self, ip, oids):
        return {oids[0]: self.lldp[ip][0].encode()}


async def fp(ip):
    return ("ssh-ed25519", "SHA256:" + ip.replace(".", "") * 3)


async def test_discovery_depth_dedupe_ranges_and_statuses():
    snmp = FakeSnmp()
    known = {"52:54:00:99:00:12": {"id": "d1", "ip": "10.99.0.12", "name": "sw-coeur"},
             "52:54:00:99:00:13": {"id": "d2", "ip": "10.99.0.13", "name": "sw-etage-1"},
             "52:54:00:99:00:14": {"id": "d3", "ip": "10.99.0.14", "name": "sw-etage-2"}}
    eng = DiscoveryEngine(snmp, ALLOWED, known, fp, max_depth=2, max_nodes=200, concurrency=4, timeout=2)
    res = await eng.run({"id": "d1", "ip": "10.99.0.12", "name": "sw-coeur", "chassis": "52:54:00:99:00:12"})
    st = {n["name"]: n["status"] for n in res["nodes"]}
    assert st == {"sw-coeur": "seed", "sw-etage-1": "known", "sw-etage-2": "known", "sw-etage-3": "new",
                  "ap-hall": "addr_missing", "sw-labo": "out_of_range"}
    assert "172.16.5.2" not in snmp.asked                       # hors plage : jamais interrogé
    assert snmp.asked.count("10.99.0.12") == 4                  # le coeur n'est interrogé qu'une fois (LLDP x3 + CDP)
    new = [n for n in res["nodes"] if n["status"] == "new"][0]
    assert new["fingerprint"].startswith("SHA256:") and new["via"]["local_port"] == "Gi1/0/3"


async def test_discovery_depth_one_and_node_limit():
    snmp = FakeSnmp()
    eng = DiscoveryEngine(snmp, ALLOWED, {}, fp, max_depth=1, max_nodes=200, concurrency=4, timeout=2)
    await eng.run({"id": "d1", "ip": "10.99.0.12", "name": "sw-coeur", "chassis": "52:54:00:99:00:12"})
    assert set(snmp.asked) == {"10.99.0.12"}
    eng = DiscoveryEngine(FakeSnmp(), ALLOWED, {}, fp, max_depth=3, max_nodes=2, concurrency=4, timeout=2)
    res = await eng.run({"id": "d1", "ip": "10.99.0.12", "name": "sw-coeur", "chassis": "52:54:00:99:00:12"})
    assert len(res["nodes"]) == 2 and res["truncated"]


async def test_notifier_only_uses_configured_https_destinations():
    calls = []

    async def smtp(msg, **kw):
        calls.append(("mail", msg["Subject"]))

    class Http:
        async def post(self, url, json):
            calls.append(("http", url))

    base = dict(database_url="x", redis_url="x", auth_issuer="x")
    n = Notifier(Settings(**base, notify_email_to="admin@vigil-demo.fr", discord_webhook_url="http://evil.example/api/webhooks/1"),
                 http=Http(), smtp_send=smtp)
    assert n.channels() == ["email"]                            # webhook non HTTPS / hors domaine : ignoré
    await n.send("sw-etage-2 ne répond plus", "Gravité : crit")
    assert calls == [("mail", "[Vigil Réseau] sw-etage-2 ne répond plus")]
    n2 = Notifier(Settings(**base, discord_webhook_url="https://discord.com/api/webhooks/1/abc"), http=Http(), smtp_send=smtp)
    assert n2.channels() == ["discord"]


async def test_ssh_never_disables_host_key_check(monkeypatch):
    """Régression : known_hosts=None désactive la vérification ; l'empreinte confirmée doit être exigée."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.collector import probes
    seen = {}

    async def fake_connect(*a, **kw):
        seen.update(kw)
        raise OSError("stop")

    monkeypatch.setattr(probes.asyncssh, "connect", fake_connect)
    pem = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                     serialization.NoEncryption()).decode()
    with pytest.raises(PermissionError):
        await probes.ssh_run("10.99.0.12", "u", pem, "", "show version")
    with pytest.raises(OSError):
        await probes.ssh_run("10.99.0.12", "u", pem, "SHA256:abc", "show version")
    assert seen["known_hosts"] == () and seen["password"] is None and seen["agent_path"] is None


def test_sanitize_strips_bidi_and_zero_width():
    assert clean("sw‮-1​") == ("sw-1", False)


CDP_ROWS = [
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.3.7.1", 1), ("1.3.6.1.4.1.9.9.23.1.2.1.1.4.7.1", bytes([10, 99, 0, 16])),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.5.7.1", b"Cisco IOS 15.0(2)SE"), ("1.3.6.1.4.1.9.9.23.1.2.1.1.6.7.1", b"sw-ancien.vigil.lab"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.7.7.1", b"Fa0/24"), ("1.3.6.1.4.1.9.9.23.1.2.1.1.8.7.1", b"cisco WS-C2960"),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.6.7.2", b"<b>x</b>"), ("1.3.6.1.4.1.9.9.23.1.2.1.1.3.7.2", 20),
    ("1.3.6.1.4.1.9.9.23.1.2.1.1.4.7.2", b"\x00" * 16),
    ("1.3.6.1.2.1.31.1.1.1.1.7", b"Gi1/0/24"),
]


def test_cdp_parse_ipv4_only_and_port_names():
    from app.collector.cdp import parse as parse_cdp
    n = parse_cdp(CDP_ROWS)
    assert n[0].name == "sw-ancien" and n[0].mgmt_ip == "10.99.0.16" and n[0].local_port == "Gi1/0/24"
    assert n[0].chassis == "cdp:sw-ancien.vigil.lab" and "WS-C2960" in n[0].descr
    assert n[1].mgmt_ip is None and n[1].suspicious        # adresse non IPv4 ignorée, nom piégé signalé


async def test_discovery_follows_cdp_and_rekeys_by_real_chassis():
    snmp = FakeSnmp()
    walk = snmp.walk

    async def walk_with_cdp(ip, base):
        if base.endswith("9.9.23.1.2.1.1"):
            snmp.asked.append(ip)
            return CDP_ROWS[:6] if ip == "10.99.0.15" else []
        if base.endswith("31.1.1.1.1"):
            return [CDP_ROWS[-1]]
        if ip == "10.99.0.16":
            snmp.asked.append(ip)
            return []
        return await walk(ip, base)

    async def get(ip, oids):
        return {oids[0]: b"52:54:00:99:00:16"} if ip == "10.99.0.16" else {oids[0]: snmp.lldp[ip][0].encode()}

    snmp.walk, snmp.get = walk_with_cdp, get
    snmp.lldp["10.99.0.15"][1].clear()
    eng = DiscoveryEngine(snmp, ALLOWED, {}, fp, max_depth=3, max_nodes=200, concurrency=4, timeout=2)
    res = await eng.run({"id": "d1", "ip": "10.99.0.12", "name": "sw-coeur", "chassis": "52:54:00:99:00:12"})
    old = {n["name"]: n for n in res["nodes"]}["sw-ancien"]
    assert old["protocol"] == "cdp" and old["chassis"] == "52:54:00:99:00:16" and old["status"] == "new"
    assert any(l["to"] == "52:54:00:99:00:16" and l["local_port"] == "Gi1/0/24" for l in res["links"])
    assert not any(l["to"].startswith("cdp:") for l in res["links"])
