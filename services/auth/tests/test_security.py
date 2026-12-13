"""Un test par menace du modèle STRIDE et par faille trouvée pendant la revue."""
import base64
import json

import jwt
import pytest
from sqlalchemy import select, text

from app.models import AuditLog, User
from app.security.audit import verify_chain
from app.security.passwords import hash_password, verify_password
from tests.conftest import (ORIGIN, SoftAuthenticator, full_login, last_code, login_password, register_passkey)

pytestmark = pytest.mark.asyncio
USER, PWD = "alice@exemple.fr", "Mot-de-passe-solide-2026"


async def make_user(env, email=USER, password=PWD):
    async with env["client"]() as c:
        r = await c.post("/auth/register", json={"email": email, "password": password})
        assert r.status_code == 202


# ------------------------------------------------------------------ mots de passe
async def test_passwords_are_argon2id_never_plaintext(env):
    h = hash_password(PWD)
    assert h.startswith("$argon2id$") and PWD not in h
    assert verify_password(h, PWD) and not verify_password(h, PWD + "x")
    await make_user(env)
    async with env["svc"].sessions() as s:
        u = (await s.execute(select(User).where(User.email == USER))).scalar_one()
        assert u.password_hash.startswith("$argon2id$")


async def test_weak_password_rejected(env):
    async with env["client"]() as c:
        r = await c.post("/auth/register", json={"email": "bob@exemple.fr", "password": "court"})
    assert r.status_code == 422


async def test_register_does_not_reveal_existing_accounts(env):
    await make_user(env)
    async with env["client"]() as c:
        again = await c.post("/auth/register", json={"email": USER, "password": PWD})
    assert again.status_code == 202 and "Si l'adresse est valide" in again.json()["detail"]


# ------------------------------------------------------------------ usurpation / force brute
async def test_unknown_email_and_wrong_password_get_the_same_answer(env):
    await make_user(env)
    async with env["client"]() as c:
        a = await c.post("/auth/login", json={"email": USER, "password": "mauvais-mot-de-passe"})
    async with env["client"](ip="203.0.113.99") as c:
        b = await c.post("/auth/login", json={"email": "personne@exemple.fr", "password": "mauvais-mot-de-passe"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json() == {"detail": "Identifiants incorrects."}


async def test_password_alone_never_opens_a_session(env):
    await make_user(env)
    async with env["client"]() as c:
        r = await c.post("/auth/login", json={"email": USER, "password": PWD})
    assert r.status_code == 200 and r.json()["next"] == "otp" and "access_token" not in r.json()


async def test_lockout_after_3_failures_survives_ip_change_vpn(env):
    await make_user(env)
    for i in range(3):
        async with env["client"](ip=f"198.51.100.{i + 1}", ua=f"bot-{i}") as c:   # nouvelle IP et nouvel appareil à chaque essai
            await c.post("/auth/login", json={"email": USER, "password": "essai-faux"})
    async with env["client"](ip="192.0.2.200", ua="vpn-tout-neuf") as c:
        r = await c.post("/auth/login", json={"email": USER, "password": PWD})   # même avec le BON mot de passe
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


async def test_lockout_applies_to_unknown_accounts_too(env):
    for _ in range(3):
        async with env["client"]() as c:
            await c.post("/auth/login", json={"email": "fantome@exemple.fr", "password": "x" * 12})
    async with env["client"](ip="192.0.2.7", ua="autre") as c:
        r = await c.post("/auth/login", json={"email": "fantome@exemple.fr", "password": "x" * 12})
    assert r.status_code == 429   # même comportement qu'un vrai compte : pas d'énumération


async def test_spoofed_forwarded_for_from_untrusted_peer_is_ignored(env):
    await make_user(env)
    # Le visiteur parle directement à l'API (pair public) et invente un X-Forwarded-For différent à chaque essai :
    for i in range(3):
        async with env["client"](ip=f"10.9.9.{i}", peer="198.51.100.66", ua="direct") as c:
            await c.post("/auth/login", json={"email": "x@exemple.fr", "password": "faux-faux-faux"})
    async with env["client"](ip="10.9.9.200", peer="198.51.100.66", ua="direct-2") as c:
        r = await c.post("/auth/login", json={"email": "y@exemple.fr", "password": "faux-faux-faux"})
    assert r.status_code == 429   # bloqué sur sa vraie IP malgré l'en-tête falsifié


# ------------------------------------------------------------------ code de vérification
async def test_otp_email_has_no_code_in_subject_and_no_links(env):
    await make_user(env)
    async with env["client"]() as c:
        await login_password(c, env["svc"], USER, PWD)
    msg = env["svc"].mailer.outbox[-1]
    assert not any(ch.isdigit() for ch in msg["Subject"])
    body = msg.get_content()
    assert "http" not in body and "5 minutes" in body


async def test_otp_is_single_use(env):
    await make_user(env)
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], USER, PWD)
        code = last_code(env["svc"])
        ok = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": code})
        replay = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": code})
    assert ok.status_code == 200 and "access_token" in ok.json()
    assert replay.status_code == 400


async def test_otp_destroyed_after_3_wrong_codes(env):
    await make_user(env)
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], USER, PWD)
        code = last_code(env["svc"])
        wrong = "000000" if code != "000000" else "111111"
        r1 = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": wrong})
        assert r1.json()["detail"]["attempts_left"] == 2
        await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": wrong})
        await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": wrong})
        late = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": code})
    assert late.status_code in (400, 429)   # défi détruit (et compte bloqué)


async def test_otp_expires(env):
    await make_user(env)
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], USER, PWD)
        code = last_code(env["svc"])
        for key in await env["redis"].keys("otp:*"):
            if not key.startswith("otp:sent"):
                await env["redis"].delete(key)          # simule les 5 minutes écoulées
        r = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": code})
    assert r.status_code in (400, 401)


# ------------------------------------------------------------------ sessions
async def test_refresh_cookie_flags(env):
    await make_user(env)
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], USER, PWD)
        r = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": last_code(env["svc"])})
    cookie = [v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith("__Host-vigil_rt=")][0]
    low = cookie.lower()
    assert "httponly" in low and "secure" in low and "samesite=strict" in low and "path=/" in low
    claims = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] == 900   # 15 minutes


async def test_refresh_rotation_and_stolen_token_reuse(env):
    await make_user(env)
    async with env["client"]() as c:
        access = await full_login(c, env["svc"], USER, PWD)
        old_cookie = c.cookies.get("__Host-vigil_rt")
        r1 = await c.post("/auth/refresh")
        assert r1.status_code == 200
        new_cookie = c.cookies.get("__Host-vigil_rt")
        assert new_cookie != old_cookie
    async with env["client"]() as thief:            # le voleur rejoue l'ancien jeton
        stolen = await thief.post("/auth/refresh", headers={"Cookie": f"__Host-vigil_rt={old_cookie}"})
    assert stolen.status_code == 401 and stolen.json()["detail"] == "Session fermée par sécurité."
    async with env["client"]() as c2:               # toute la famille est fermée, y compris le jeton légitime
        assert (await c2.post("/auth/refresh", headers={"Cookie": f"__Host-vigil_rt={new_cookie}"})).status_code == 401
        me = await c2.get("/auth/me", headers={"Authorization": f"Bearer {access}"})
        assert me.status_code == 401                 # et les jetons d'accès de cette session aussi


async def test_refresh_refuses_foreign_origin_csrf(env):
    await make_user(env)
    async with env["client"]() as c:
        await full_login(c, env["svc"], USER, PWD)
        r = await c.post("/auth/refresh", headers={"Origin": "https://site-malveillant.example"})
    assert r.status_code == 403


async def test_forged_or_unsigned_tokens_rejected(env):
    none_token = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode() + "." + \
        base64.urlsafe_b64encode(json.dumps({"sub": "x", "aud": "vigil", "iss": ORIGIN, "exp": 9999999999, "iat": 1}).encode()).rstrip(b"=").decode() + "."
    hs_token = jwt.encode({"sub": "x", "aud": "vigil", "iss": ORIGIN, "exp": 9999999999, "iat": 1}, "secret", algorithm="HS256")
    async with env["client"]() as c:
        for t in (none_token, hs_token, "nimportequoi"):
            assert (await c.get("/auth/me", headers={"Authorization": f"Bearer {t}"})).status_code == 401


# ------------------------------------------------------------------ élévation de privilèges
async def test_rbac_is_enforced_server_side(env):
    await make_user(env)
    async with env["client"]() as c:
        token = await full_login(c, env["svc"], USER, PWD)
        r = await c.get("/auth/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


async def test_admin_without_face_cannot_use_admin_routes(env, admin_creds):
    async with env["client"]() as c:
        token = await full_login(c, env["svc"], *admin_creds)
        r = await c.get("/auth/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403 and r.headers.get("X-Passkey-Required") == "1"


async def _admin_with_face(env, admin_creds, authenticator):
    async with env["client"]() as c:
        token = await full_login(c, env["svc"], *admin_creds)
        assert (await register_passkey(c, token, authenticator)).status_code == 201
        # nouvelle connexion : désormais mot de passe + code + visage
        return await full_login(c, env["svc"], *admin_creds, authenticator=authenticator)


async def test_admin_login_requires_code_and_face(env, admin_creds):
    auth = SoftAuthenticator()
    token = await _admin_with_face(env, admin_creds, auth)
    claims = jwt.decode(token, options={"verify_signature": False})
    assert set(claims["amr"]) == {"pwd", "otp", "webauthn"}


async def test_critical_action_needs_stepup_bound_to_action_and_target(env, admin_creds):
    auth = SoftAuthenticator()
    await make_user(env)
    await make_user(env, "victime@exemple.fr")
    token = await _admin_with_face(env, admin_creds, auth)
    h = {"Authorization": f"Bearer {token}"}
    async with env["client"]() as c:
        users = {u["email"]: u["id"] for u in (await c.get("/auth/admin/users", headers=h)).json()}
        alice, other = users[USER], users["victime@exemple.fr"]
        no_stepup = await c.delete(f"/auth/admin/users/{alice}", headers=h)
        assert no_stepup.status_code == 403 and no_stepup.headers["X-Step-Up-Required"] == "users:delete"

        start = (await c.post("/auth/stepup/start", headers=h, json={"action": "users:delete", "target": alice})).json()
        assert start["required"] == ["otp", "webauthn"]
        v = await c.post("/auth/stepup/verify", headers=h, json={"flow_id": start["flow_id"], "code": last_code(env["svc"]),
                                                                 "credential": auth.assert_(start["webauthn_options"])})
        step = v.json()["step_up_token"]
        wrong_target = await c.delete(f"/auth/admin/users/{other}", headers={**h, "X-Step-Up": step})
        assert wrong_target.status_code == 403
        ok = await c.delete(f"/auth/admin/users/{alice}", headers={**h, "X-Step-Up": step})
        assert ok.status_code == 204, ok.text
        replay = await c.delete(f"/auth/admin/users/{alice}", headers={**h, "X-Step-Up": step})
        assert replay.status_code == 403


async def test_stepup_code_alone_is_not_enough(env, admin_creds):
    auth, intruder = SoftAuthenticator(), SoftAuthenticator()
    await make_user(env)
    token = await _admin_with_face(env, admin_creds, auth)
    h = {"Authorization": f"Bearer {token}"}
    async with env["client"]() as c:
        start = (await c.post("/auth/stepup/start", headers=h, json={"action": "users:delete", "target": "x"})).json()
        v = await c.post("/auth/stepup/verify", headers=h, json={"flow_id": start["flow_id"], "code": last_code(env["svc"]),
                                                                 "credential": intruder.assert_(start["webauthn_options"])})
    assert v.status_code == 401


# ------------------------------------------------------------------ faille n°3 de la revue
async def test_adding_a_passkey_later_requires_stepup(env):
    await make_user(env)
    async with env["svc"].sessions() as s:
        u = (await s.execute(select(User).where(User.email == USER))).scalar_one()
        from datetime import timedelta
        from app.models import now_utc
        u.created_at = now_utc() - timedelta(days=2)
        await s.commit()
    async with env["client"]() as c:
        token = await full_login(c, env["svc"], USER, PWD)
        r = await register_passkey(c, token, SoftAuthenticator())
    assert r.status_code == 403 and r.headers["X-Step-Up-Required"] == "factors:add"


# ------------------------------------------------------------------ altération / répudiation
async def test_every_login_is_audited_with_ip_device_time(env, admin_creds):
    async with env["client"](ip="203.0.113.42", ua="Firefox Linux") as c:
        await full_login(c, env["svc"], *admin_creds)
    async with env["svc"].sessions() as s:
        e = (await s.execute(select(AuditLog).where(AuditLog.action == "login"))).scalars().first()
    assert e.ip == "203.0.113.42" and e.user_agent == "Firefox Linux" and e.ts is not None


async def test_audit_chain_detects_tampering(env):
    await make_user(env)
    async with env["client"]() as c:
        await c.post("/auth/login", json={"email": USER, "password": "faux-mot-de-passe"})
        await full_login(c, env["svc"], USER, PWD)
    key = env["svc"].settings.audit_hmac_key
    async with env["svc"].sessions() as s:
        assert (await verify_chain(s, key)).ok
        await s.execute(text("UPDATE audit_log SET outcome='success' WHERE outcome='failure'"))   # quelqu'un maquille un échec
        await s.commit()
        report = await verify_chain(s, key)
    assert not report.ok and report.reason == "contenu modifié"


async def test_report_closes_other_sessions(env):
    await make_user(env)
    async with env["client"](ua="telephone") as c1:
        t1 = await full_login(c1, env["svc"], USER, PWD)
    async with env["client"](ua="pc-vole") as c2:
        t2 = await full_login(c2, env["svc"], USER, PWD)
    async with env["client"]() as c:
        r = await c.post("/auth/account/report", headers={"Authorization": f"Bearer {t1}"}, json={"reason": "unknown"})
        assert r.status_code == 200 and r.json()["sessions_closed"] == 1 and r.json()["reference"].startswith("SIG-")
        assert (await c.get("/auth/me", headers={"Authorization": f"Bearer {t2}"})).status_code == 401
        assert (await c.get("/auth/me", headers={"Authorization": f"Bearer {t1}"})).status_code == 200


# ------------------------------------------------------------------ en-têtes et OIDC
async def test_security_headers(env):
    async with env["client"]() as c:
        r = await c.get("/auth/health")
    for h in ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options"):
        assert h in r.headers
    assert r.headers["cache-control"] == "no-store"


async def test_jwks_exposes_public_key_only(env):
    async with env["client"]() as c:
        k = (await c.get("/.well-known/jwks.json")).json()["keys"][0]
    assert k["kty"] == "OKP" and k["alg"] == "EdDSA" and "d" not in k
