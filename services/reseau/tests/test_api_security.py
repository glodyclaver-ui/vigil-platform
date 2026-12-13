"""Contrôle d'accès, double validation, inventaire : chaque règle de docs/DECISIONS.md, prouvée."""
import asyncio
import json

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from app.models import AccessProfile, AuditLog, Device, Discovery
from app.vault import VaultError, VaultReader
from tests.conftest import H, fake_collector

READ = {"net:read"}
CONF = {"net:read", "net:config", "net:alerts:ack"}
FP = "SHA256:eBTVKFciHK+pjVjV43E6lAwDFCS2IsQwpw41QNun3Cw"


async def test_no_token_and_forged_tokens_are_refused(env):
    assert (await env.client.get("/reseau/devices")).status_code == 401
    uid = env.auth.user(["lecteur"], READ)
    other = Ed25519PrivateKey.generate()
    forged = env.auth.token(uid, key=other)                                   # signé par une autre clé
    assert (await env.client.get("/reseau/devices", headers=H(forged))).status_code == 401
    hs = jwt.encode({"sub": uid, "aud": "vigil", "iss": "https://vigil.test"}, "x" * 32, algorithm="HS256",
                    headers={"kid": "k1"})                                    # confusion d'algorithme
    assert (await env.client.get("/reseau/devices", headers=H(hs))).status_code == 401
    wrong_aud = env.auth.token(uid, aud="vigil-stepup")                       # jeton de double validation ≠ accès
    assert (await env.client.get("/reseau/devices", headers=H(wrong_aud))).status_code == 401


async def test_closed_session_and_removed_rights_apply_immediately(env):
    uid = env.auth.user(["technicien"], CONF - {"net:config"})
    tok = env.auth.token(uid)
    assert (await env.client.get("/reseau/devices", headers=H(tok))).status_code == 200
    env.auth.users[uid]["permissions"] = []                                   # rôle retiré dans Vigil Sécurité
    assert (await env.client.get("/reseau/devices", headers=H(tok))).status_code == 403
    env.auth.revoked.add(uid)                                                 # session fermée
    assert (await env.client.get("/reseau/devices", headers=H(tok))).status_code == 401


async def test_reader_cannot_configure_and_admin_needs_face(env):
    reader = env.auth.token(env.auth.user(["lecteur"], READ))
    r = await env.client.put("/reseau/settings/ranges", json={"ranges": ["10.99.0.0/24"]}, headers=H(reader))
    assert r.status_code == 403
    admin_pwd_only = env.auth.token(env.auth.user(["admin"], CONF, amr=("pwd", "otp")))
    r = await env.client.get("/reseau/devices", headers=H(admin_pwd_only))
    assert r.status_code == 403 and r.headers.get("x-passkey-required") == "1"


async def test_stepup_is_bound_to_action_target_factors_and_single_use(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    body = {"ranges": ["10.99.0.0/24", "10.8.99.0/24"]}
    r = await env.client.put("/reseau/settings/ranges", json=body, headers=H(tok))
    assert r.status_code == 403 and r.headers["x-step-up-required"] == "net:config"
    for bad in (env.auth.stepup(uid, "bak:restore", "ranges"),               # autre action
                env.auth.stepup(uid, "net:config", "autre-cible"),           # autre cible
                env.auth.stepup(uid, "net:config", "ranges", amr=("otp",)),  # visage manquant
                env.auth.stepup(env.auth.user(["admin"], CONF), "net:config", "ranges")):  # autre personne
        assert (await env.client.put("/reseau/settings/ranges", json=body, headers=H(tok, bad))).status_code == 403
    good = env.auth.stepup(uid, "net:config", "ranges")
    assert (await env.client.put("/reseau/settings/ranges", json=body, headers=H(tok, good))).status_code == 200
    assert (await env.client.put("/reseau/settings/ranges", json=body, headers=H(tok, good))).status_code == 403  # rejeu


async def test_dangerous_ranges_are_refused(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    for bad in (["127.0.0.0/8"], ["169.254.0.0/16"], ["0.0.0.0/0"], ["10.0.0.0/4"]):
        r = await env.client.put("/reseau/settings/ranges", json={"ranges": bad},
                                 headers=H(tok, env.auth.stepup(uid, "net:config", "ranges")))
        assert r.status_code == 422, bad


async def test_connection_test_only_inside_allowed_ranges(env):
    tok = env.auth.token(env.auth.user(["admin"], CONF))
    for ip in ("127.0.0.1", "169.254.169.254", "8.8.8.8", "10.98.0.12"):
        r = await env.client.post("/reseau/devices/test", json={"ip": ip, "profile_id": "p1"}, headers=H(tok))
        assert r.status_code == 422, ip
    assert await env.redis.llen("reseau:jobs") == 0                          # aucune tâche n'est partie
    result = {"ok": True, "fingerprint": FP, "snmp": {"ok": True}}
    r, job = await asyncio.gather(env.client.post("/reseau/devices/test", json={"ip": "10.99.0.15", "profile_id": "p1"},
                                                  headers=H(tok)), _answer(env, result))
    assert r.status_code == 200 and r.json()["fingerprint"] == FP and job["ip"] == "10.99.0.15"


async def _answer(env, result, kind="test"):
    for _ in range(50):
        if await env.redis.llen("reseau:jobs"):
            return await fake_collector(env.redis, result, kind)
        await asyncio.sleep(0.05)
    raise AssertionError("aucune tâche")


async def test_device_needs_successful_test_matching_fingerprint_and_stepup(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    dev = {"name": "sw-etage-3", "ip": "10.99.0.15", "profile_id": "p1", "confirmed_fingerprint": FP}
    assert (await env.client.post("/reseau/devices", json=dev, headers=H(tok))).status_code == 409   # pas de test
    await env.redis.set("reseau:test:10.99.0.15", json.dumps({"ok": False, "fingerprint": FP}))
    assert (await env.client.post("/reseau/devices", json=dev, headers=H(tok))).status_code == 409   # test raté
    await env.redis.set("reseau:test:10.99.0.15", json.dumps({"ok": True, "fingerprint": FP.replace("e", "f"),
                                                              "snmp": {"chassis": "52:54:00:99:00:15"}}))
    assert (await env.client.post("/reseau/devices", json=dev, headers=H(tok))).status_code == 409   # empreinte ≠
    await env.redis.set("reseau:test:10.99.0.15", json.dumps({"ok": True, "fingerprint": FP,
                                                              "snmp": {"chassis": "52:54:00:99:00:15", "sys_descr": "IOS"}}))
    r = await env.client.post("/reseau/devices", json=dev, headers=H(tok))
    assert r.status_code == 403                                               # double validation exigée
    r = await env.client.post("/reseau/devices", json=dev, headers=H(tok, env.auth.stepup(uid, "net:config", "10.99.0.15")))
    assert r.status_code == 201 and r.json()["ssh_fingerprint"] == FP
    bad = dict(dev, name="x", ip="8.8.8.8")
    assert (await env.client.post("/reseau/devices", json=bad, headers=H(tok))).status_code == 422
    async with env.svc.sessions() as s:
        log = (await s.execute(select(AuditLog).where(AuditLog.action == "device.create"))).scalar_one()
        assert "10.99.0.15" in log.details and log.actor_id == uid


async def test_profile_secrets_are_sealed_for_the_collector_only(env):
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    body = {"name": "Siège", "snmp_user": "vigil-mon", "snmp_auth": "phrase-auth-tres-longue", "snmp_priv": "phrase-priv-tres-longue"}
    r, _ = await asyncio.gather(env.client.post("/reseau/profiles", json=body,
                                                headers=H(tok, env.auth.stepup(uid, "net:config", "profile:Siège"))),
                                _answer(env, {"ok": True, "public_key": "ssh-ed25519 AAAA vigil"}, "genkey"))
    assert r.status_code == 201 and r.json()["ssh_public_key"].startswith("ssh-ed25519")
    listed = (await env.client.get("/reseau/profiles", headers=H(tok))).text
    assert "phrase-auth" not in listed and "phrase-priv" not in listed
    async with env.svc.sessions() as s:
        prof = (await s.execute(select(AccessProfile).where(AccessProfile.name == "Siège"))).scalar_one()
    assert b"phrase-auth" not in prof.snmp_secret
    assert not hasattr(env.svc.vault, "open")                                 # l'API ne sait pas déchiffrer
    from tests.conftest import b64pem
    reader = VaultReader(b64pem(env.vault_priv, True))
    assert reader.open(prof.snmp_secret, f"profile:{prof.id}:snmp")["auth"] == "phrase-auth-tres-longue"
    with pytest.raises(VaultError):
        reader.open(prof.snmp_secret, "profile:p1:snmp")                       # déplacé vers une autre ligne


async def test_discovery_requires_face_and_import_requires_confirmed_fingerprints(env):
    uid = env.auth.user(["technicien"], CONF, amr=("pwd", "otp"))
    r = await env.client.post("/reseau/discoveries", json={"seed_device_id": "d1", "depth": 2}, headers=H(env.auth.token(uid)))
    assert r.status_code == 403
    uid = env.auth.user(["admin"], CONF)
    tok = env.auth.token(uid)
    r = await env.client.post("/reseau/discoveries", json={"seed_device_id": "d1", "depth": 5}, headers=H(tok))
    assert r.status_code == 422                                               # profondeur bornée à 3
    r = await env.client.post("/reseau/discoveries", json={"seed_device_id": "d1", "depth": 2}, headers=H(tok))
    assert r.status_code == 202
    did = r.json()["id"]
    result = {"nodes": [
        {"chassis": "52:54:00:99:00:15", "name": "sw-etage-3", "ip": "10.99.0.15", "status": "new", "fingerprint": FP, "descr": ""},
        {"chassis": "aa:bb", "name": "sw-labo", "ip": "172.16.5.2", "status": "out_of_range", "fingerprint": "", "descr": ""},
        {"chassis": "cc:dd", "name": "ap-hall", "ip": None, "status": "addr_missing", "fingerprint": "", "descr": ""}],
        "links": [], "stats": {}}
    async with env.svc.sessions() as s:
        d = await s.get(Discovery, did)
        d.status, d.result = "done", result
        await s.commit()
    imp = {"chassis": ["aa:bb"], "fingerprints": {}}
    assert (await env.client.post(f"/reseau/discoveries/{did}/import", json=imp, headers=H(tok))).status_code == 422
    imp = {"chassis": ["52:54:00:99:00:15"], "fingerprints": {"52:54:00:99:00:15": "SHA256:" + "A" * 43}}
    assert (await env.client.post(f"/reseau/discoveries/{did}/import", json=imp, headers=H(tok))).status_code == 409
    imp["fingerprints"] = {"52:54:00:99:00:15": FP}
    assert (await env.client.post(f"/reseau/discoveries/{did}/import", json=imp, headers=H(tok))).status_code == 403
    r = await env.client.post(f"/reseau/discoveries/{did}/import", json=imp,
                              headers=H(tok, env.auth.stepup(uid, "net:config", f"discovery:{did}")))
    assert r.status_code == 201 and r.json()["created"][0]["ip"] == "10.99.0.15"
    async with env.svc.sessions() as s:
        dev = (await s.execute(select(Device).where(Device.ip == "10.99.0.15"))).scalar_one()
        assert dev.ssh_hostkey_fp == FP and dev.profile_id == "p1"


async def test_unknown_fields_are_rejected(env):
    uid = env.auth.user(["admin"], CONF)
    r = await env.client.post("/reseau/devices/test", json={"ip": "10.99.0.15", "profile_id": "p1", "port": 22},
                              headers=H(env.auth.token(uid)))
    assert r.status_code == 422
