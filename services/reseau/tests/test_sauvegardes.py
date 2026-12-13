"""Vigil Sauvegardes : masquage, conformité, garde-fous, API (droits, quatre yeux, code + visage), collecteur."""
import json

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.backup_main import create_app
from app.collector import probes
from app.collector.worker import Collector
from app.models import AccessProfile, BackupVersion, ComplianceRule, Deployment, Device, Restore
from app.sauvegardes import texte
from tests.conftest import H

RULES = [dict(id=a, name=b, kind=c, pattern=d, severity=e, advice=f) for a, b, c, d, e, f in texte.BUILTIN_RULES]
FP = "SHA256:eBTVKFciHK+pjVjV43E6lAwDFCS2IsQwpw41QNun3Cw"
CONFIG = """! Last configuration change at 09:41:07 UTC
hostname sw-coeur
service password-encryption
enable secret 9 $9$abcdefgh$0123456789
username admin privilege 15 secret 9 $9$zz$yy
ip ssh version 2
no ip http server
ip dhcp snooping
ip arp inspection vlan 10,20
snmp-server user vigil-mon VIGIL v3 auth sha256 AUTHSECRET priv aes 128 PRIVSECRET
ntp server 10.99.0.1
logging host 10.99.0.10
line vty 0 15
 transport input ssh
end
"""


# ---------------------------------------------------------------------- texte
def test_normalize_mask_and_compliance():
    n = texte.normalize(CONFIG + "\x1b[31m‮")
    assert "Last configuration change" not in n and "\x1b" not in n and "‮" not in n
    m = texte.mask(n, b"k" * 32)
    for secret in ("AUTHSECRET", "PRIVSECRET", "$9$abcdefgh", "$9$zz"):
        assert secret not in m
    assert "service password-encryption" in m and m.count("<masqué:") == 4
    assert texte.mask(n, b"k" * 32) == m                       # stable : les comparaisons restent lisibles
    assert texte.evaluate(n, RULES)["failed"] == []
    bad = n.replace(" transport input ssh", " transport input telnet ssh") + "snmp-server community public RO\n"
    assert {f["id"] for f in texte.evaluate(bad, RULES)["failed"]} == {"telnet", "snmp-v1v2"}


def test_rules_and_deployment_guards():
    for bad in ("(a+)+$", "(.*)*", "(?=x)", "x" * 201, "["):
        with pytest.raises(texte.RuleRefused):
            texte.check_pattern(bad)
    for line in ("reload", "write erase", "no ip ssh version 2", "username bob privilege 15 password 0 abc",
                 "aaa new-model", "snmp-server community public RO", "line vty 0 4 transport input telnet",
                 "enable secret 0 x", "do show run", "event manager applet X"):
        with pytest.raises(texte.RuleRefused):
            texte.check_lines([line] if "line vty" not in line else [" transport input telnet"])
    assert texte.check_lines(["ip arp inspection vlan 30", "", "no ip http server"]) == ["ip arp inspection vlan 30", "no ip http server"]
    after = texte.predict("hostname x\nip http server\nend\n", ["no ip http server", "ntp server 1.1.1.1"])
    assert after == "hostname x\nntp server 1.1.1.1\nend\n"


# ---------------------------------------------------------------------- API
@pytest.fixture
async def benv(env):
    async with env.svc.sessions() as s:
        prof = await s.get(AccessProfile, "p1")
        prof.ssh_write_key_secret = b"sealed"
        d = await s.get(Device, "d1")
        d.ssh_hostkey_fp = FP
        s.add(Device(id="d2", name="sw-etage-1", ip="10.99.0.13", profile_id="p1", ssh_hostkey_fp=FP))
        for rid, name, kind, pattern, sev, adv in texte.BUILTIN_RULES:
            s.add(ComplianceRule(id=rid, name=name, kind=kind, pattern=pattern, severity=sev, advice=adv, builtin=True))
        raw = texte.normalize(CONFIG)
        for dev in ("d1", "d2"):
            s.add(BackupVersion(id=f"v-{dev}", device_id=dev, sha256=texte.sha256(raw), size=len(raw), lines=15,
                                masked=texte.mask(raw, b"k" * 32), sealed_raw=env.svc.vault.seal({"config": raw}, f"backup:v-{dev}"),
                                trigger="planifiée", compliance=texte.evaluate(raw, RULES)))
        await s.commit()
    async with AsyncClient(transport=ASGITransport(app=create_app(env.svc)), base_url="https://vigil.test") as c:
        env.b = c
        yield env


BAK = {"bak:read", "bak:run", "bak:approve", "bak:restore", "bak:download"}


async def test_read_never_exposes_secrets(benv):
    tok = benv.auth.token(benv.auth.user(["lecteur"], {"bak:read"}))
    v = (await benv.b.get("/sauvegardes/versions/v-d1", headers=H(tok))).json()
    assert "AUTHSECRET" not in json.dumps(v) and "<masqué:" in v["config"]
    devs = (await benv.b.get("/sauvegardes/devices", headers=H(tok))).json()
    assert {d["name"] for d in devs} == {"sw-coeur", "sw-etage-1"} and devs[0]["last"]["compliance"]["failed"] == []
    assert (await benv.b.get("/sauvegardes/versions/v-d1/download", headers=H(tok))).status_code == 403
    assert (await benv.b.post("/sauvegardes/run", headers=H(tok), json={})).status_code == 403
    assert (await benv.b.get("/sauvegardes/overview")).status_code == 401


async def test_run_now(benv):
    tok = benv.auth.token(benv.auth.user(["technicien"], {"bak:read", "bak:run"}))
    r = await benv.b.post("/sauvegardes/run", headers=H(tok), json={"device_ids": ["d1"]})
    assert r.status_code == 202 and r.json()["job"]
    job = json.loads(await benv.redis.lpop("reseau:jobs"))
    assert job["kind"] == "backup" and job["device_ids"] == ["d1"] and job["trigger"] == "manuelle"
    assert (await benv.b.post("/sauvegardes/run", headers=H(tok), json={"device_ids": ["inconnu"]})).status_code == 404
    assert (await benv.b.post("/sauvegardes/run", headers=H(tok), json={})).status_code == 202


async def test_download_needs_stepup_bound_to_version(benv):
    uid = benv.auth.user(["admin"], BAK)
    tok = benv.auth.token(uid)
    assert (await benv.b.get("/sauvegardes/versions/v-d1/download", headers=H(tok))).status_code == 403
    other = benv.auth.stepup(uid, "bak:download", "version:v-d2")
    assert (await benv.b.get("/sauvegardes/versions/v-d1/download", headers=H(tok, other))).status_code == 403
    r = await benv.b.get("/sauvegardes/versions/v-d1/download", headers=H(tok, benv.auth.stepup(uid, "bak:download", "version:v-d1")))
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and "PRIVSECRET" not in r.text


async def test_restore_rules(benv):
    uid = benv.auth.user(["admin"], BAK)
    tok = benv.auth.token(uid)
    tech = benv.auth.token(benv.auth.user(["technicien"], {"bak:read", "bak:run"}))
    body = {"device_id": "d1", "version_id": "v-d1"}
    assert (await benv.b.post("/sauvegardes/restores", headers=H(tech), json=body)).status_code == 403
    assert (await benv.b.post("/sauvegardes/restores", headers=H(tok), json={"device_id": "d1", "version_id": "v-d2"})).status_code == 422
    assert (await benv.b.post("/sauvegardes/restores", headers=H(tok), json=body)).status_code == 403
    r = await benv.b.post("/sauvegardes/restores", headers=H(tok, benv.auth.stepup(uid, "bak:restore", "restore:d1:v-d1")), json=body)
    assert r.status_code == 202 and r.json()["revert_timer_s"] == 120
    job = json.loads(await benv.redis.lpop("reseau:jobs"))
    assert job["kind"] == "restore"
    r = await benv.b.post("/sauvegardes/restores", headers=H(tok, benv.auth.stepup(uid, "bak:restore", "restore:d1:v-d1")), json=body)
    assert r.status_code == 409                                         # une seule à la fois


async def test_deployment_four_eyes(benv):
    alice = benv.auth.user(["admin"], BAK)
    bob = benv.auth.user(["admin"], BAK)
    ta, tb = benv.auth.token(alice), benv.auth.token(bob)
    r = await benv.b.post("/sauvegardes/deployments", headers=H(ta), json={"name": "Danger", "lines": ["reload"], "device_ids": ["d1"]})
    assert r.status_code == 422 and "redémarre" in r.json()["detail"]
    r = await benv.b.post("/sauvegardes/deployments", headers=H(ta),
                          json={"name": "Couper HTTP", "lines": ["ip http server"], "device_ids": ["d1", "d2"]})
    assert r.status_code == 201
    dep = r.json()
    assert dep["status"] == "pending" and dep["preview"]["d1"]["breaks"] == ["http"] and dep["preview"]["d1"]["added"] == 1
    did = dep["id"]
    assert (await benv.b.post(f"/sauvegardes/deployments/{did}/approve", headers=H(ta, benv.auth.stepup(alice, "bak:restore", f"deploy:{did}")))).status_code == 403
    assert (await benv.b.post(f"/sauvegardes/deployments/{did}/approve", headers=H(tb))).status_code == 403
    r = await benv.b.post(f"/sauvegardes/deployments/{did}/approve", headers=H(tb, benv.auth.stepup(bob, "bak:restore", f"deploy:{did}")))
    assert r.status_code == 202 and r.json()["status"] == "running" and r.json()["approved_by"]
    assert json.loads(await benv.redis.lpop("reseau:jobs"))["kind"] == "deploy"


async def test_rules_crud(benv):
    tok = benv.auth.token(benv.auth.user(["admin"], BAK))
    assert (await benv.b.post("/sauvegardes/rules", headers=H(tok), json={"name": "ReDoS", "kind": "forbidden", "pattern": "(a+)+"})).status_code == 422
    r = await benv.b.post("/sauvegardes/rules", headers=H(tok), json={"name": "Bannière", "kind": "required", "pattern": "^banner motd"})
    assert r.status_code == 201
    assert (await benv.b.delete("/sauvegardes/rules/ssh-v2", headers=H(tok))).status_code == 409
    assert (await benv.b.patch("/sauvegardes/rules/ssh-v2", headers=H(tok), json={"enabled": False})).json()["enabled"] is False
    assert (await benv.b.delete(f"/sauvegardes/rules/{r.json()['id']}", headers=H(tok))).status_code == 204


# ---------------------------------------------------------------------- collecteur (faux équipement)
class FakeDevice:
    """Imite le compte de lecture et le compte de modification d'un équipement du labo."""
    def __init__(self, config, breaks_on=None):
        self.config, self.pending, self.breaks_on, self.calls = config, None, breaks_on, []

    async def ssh_exec(self, host, user, pem, fp, command, stdin=None, timeout=8):
        self.calls.append((host, user, command))
        assert fp == FP
        if command == "show running-config":
            return 0, self.config
        if command == "show version":
            return (1, "% Interface de gestion désactivée") if self.breaks_on and self.breaks_on in self.config else (0, "ok")
        if command.startswith("configure"):
            if command == "configure confirm":
                self.pending = None
                return 0, "Configuration confirmée."
            self.pending = self.config
            if "replace" in command:
                self.config = stdin
            else:
                self.config = texte.predict(self.config, [x for x in stdin.splitlines() if x])
            return 0, "appliqué"
        return 1, "% Commande non autorisée"


@pytest.fixture
async def coll(benv, monkeypatch):
    class N:
        sent = []
        async def send(self, t, b): self.sent.append(t)

    c = Collector(benv.settings, benv.svc.sessions, benv.redis, N(), frozenset())
    c._key = lambda prof, write: ("vigil-admin" if write else "vigil-backup", "PEM")

    class Snmp:
        async def get(self, ip, oids): return {oids[0]: b"x"}
    c.snmp_for = lambda prof: Snmp()

    async def ping(ip, timeout=1.0): return 1.0
    monkeypatch.setattr(probes, "ping", ping)
    import asyncio
    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda *_a, **_k: real_sleep(0))
    benv.c, benv.n = c, N
    return benv


async def test_backup_dedup_and_outside_change(coll, monkeypatch):
    dev = FakeDevice(CONFIG)
    monkeypatch.setattr(probes, "ssh_exec", dev.ssh_exec)
    r = await coll.c.backup_device("d1", "planifiée")
    assert r["changed"] is False                                          # même texte : pas de nouvelle version
    dev.config = CONFIG.replace("no ip http server", "ip http server")
    r = await coll.c.backup_device("d1", "planifiée")
    assert r["changed"] is True
    async with coll.svc.sessions() as s:
        v = await s.get(BackupVersion, r["version"])
        assert v.outside_vigil and [f["id"] for f in v.compliance["failed"]] == ["http"]
        assert coll.c.vault.open(v.sealed_raw, f"backup:{v.id}")["config"].count("AUTHSECRET") == 1
    assert any("hors de Vigil" in t for t in coll.n.sent) and any("plus conforme" in t for t in coll.n.sent)


async def test_restore_confirmed_or_left_to_revert(coll, monkeypatch):
    dev = FakeDevice(CONFIG.replace("ntp server 10.99.0.1\n", ""))
    monkeypatch.setattr(probes, "ssh_exec", dev.ssh_exec)
    async with coll.svc.sessions() as s:
        s.add(Restore(id="r1", device_id="d1", version_id="v-d1", requested_by="a@b"))
        await s.commit()
    assert (await coll.c.job_restore({"restore_id": "r1"}))["ok"]
    assert "ntp server" in dev.config and dev.pending is None
    assert [c[1] for c in dev.calls if c[2].startswith("configure")] == ["vigil-admin", "vigil-admin"]   # compte de modification
    # version qui coupe la gestion : vérification ratée -> AUCUNE confirmation
    broken = FakeDevice(CONFIG, breaks_on="shutdown management")
    monkeypatch.setattr(probes, "ssh_exec", broken.ssh_exec)
    raw = texte.normalize(CONFIG.replace("end\n", "shutdown management\nend\n"))
    async with coll.svc.sessions() as s:
        s.add(BackupVersion(id="v-bad", device_id="d1", sha256="x", size=1, masked="", trigger="manuelle",
                            sealed_raw=coll.c.vault.seal({"config": raw}, "backup:v-bad")))
        s.add(Restore(id="r2", device_id="d1", version_id="v-bad", requested_by="a@b"))
        await s.commit()
    assert not (await coll.c.job_restore({"restore_id": "r2"}))["ok"]
    assert "configure confirm" not in [c[2] for c in broken.calls] and broken.pending is not None
    async with coll.svc.sessions() as s:
        r = await s.get(Restore, "r2")
        assert r.status == "reverted" and any(x["step"] == "pas de confirmation" for x in r.log)


async def test_deploy_test_device_first_then_stop_at_first_error(coll, monkeypatch):
    devices = {"10.99.0.12": FakeDevice(CONFIG), "10.99.0.13": FakeDevice(CONFIG, breaks_on="shutdown management")}
    async def route(host, *a, **k): return await devices[host].ssh_exec(host, *a, **k)
    monkeypatch.setattr(probes, "ssh_exec", route)
    async with coll.svc.sessions() as s:
        for i in range(3, 9):
            s.add(Device(id=f"x{i}", name=f"sw-{i}", ip=f"10.99.0.{20 + i}", profile_id="p1", ssh_hostkey_fp=FP))
        s.add(Deployment(id="dep", name="t", lines=["shutdown management"], device_ids=["d1", "d2"] + [f"x{i}" for i in range(3, 9)],
                         status="running", created_by="u", created_by_email="a@b"))
        await s.commit()
    devices["10.99.0.12"].breaks_on = None
    assert not (await coll.c.job_deploy({"deployment_id": "dep"}))["ok"]
    async with coll.svc.sessions() as s:
        d = await s.get(Deployment, "dep")
        st = {v["name"]: v["status"] for v in d.results["devices"].values()}
    assert d.status == "stopped" and st["sw-coeur"] == "appliqué"            # équipement test d'abord
    assert st["sw-etage-1"].startswith("échec")                               # 1er lot : erreur
    assert all(st[f"sw-{i}"].startswith("non lancé") for i in range(7, 9))    # lots suivants jamais lancés
