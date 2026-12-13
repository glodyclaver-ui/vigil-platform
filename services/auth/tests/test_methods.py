"""Autres méthodes de vérification (comme chez Google) : application d'authentification, codes de secours,
« Essayer une autre méthode » — sans affaiblir les règles des administrateurs."""
import time

import jwt

from app.security import methods as mth
from tests.conftest import SoftAuthenticator, full_login, last_code, login_password, register_passkey
from tests.test_security import PWD, USER, _admin_with_face, make_user


def test_totp_rfc6238_vectors_and_replay():
    import base64
    sec = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert mth.totp_now(sec, 59) == "287082" and mth.totp_now(sec, 1111111109) == "081804"
    step = mth.totp_check(sec, "287082", None, at=59)
    assert step == 1 and mth.totp_check(sec, "287082", step, at=59) is None      # rejeu refusé
    assert mth.totp_check(sec, "28708", None, at=59) is None and mth.totp_check(sec, "abcdef", None, at=59) is None
    blob = mth.seal_secret(sec, "u1", "k" * 32)
    assert sec.encode() not in blob and mth.open_secret(blob, "u1", "k" * 32) == sec
    try:
        mth.open_secret(blob, "u2", "k" * 32)                                     # déplacé sur un autre compte
        raise AssertionError
    except Exception as e:
        assert type(e).__name__ == "InvalidTag"


async def _user_token(env):
    await make_user(env)
    async with env["client"]() as c:
        return await full_login(c, env["svc"], USER, PWD)


async def _enable_totp(env, c, h):
    setup = (await c.post("/auth/account/totp/setup", headers=h)).json()
    assert setup["uri"].startswith("otpauth://totp/Vigil:") and isinstance(setup["qr"][0][0], int)
    return setup["secret"]


async def test_enable_totp_needs_strong_proof_then_login_with_app(env):
    token = await _user_token(env)
    auth = SoftAuthenticator()
    h = {"Authorization": f"Bearer {token}"}
    async with env["client"]() as c:
        assert (await register_passkey(c, token, auth)).status_code == 201       # 1er facteur à l'inscription
        secret = await _enable_totp(env, c, h)
        r = await c.post("/auth/account/totp/enable", headers=h, json={"code": mth.totp_now(secret)})
        assert r.status_code == 403 and r.headers["X-Step-Up-Required"] == "factors:add"
        start = (await c.post("/auth/stepup/start", headers=h, json={"action": "factors:add"})).json()
        step = (await c.post("/auth/stepup/verify", headers=h, json={"flow_id": start["flow_id"], "code": last_code(env["svc"]),
                                                                     "credential": auth.assert_(start["webauthn_options"])})).json()["step_up_token"]
        r = await c.post("/auth/account/totp/enable", headers={**h, "X-Step-Up": step}, json={"code": mth.totp_now(secret)})
        assert r.status_code == 200 and r.json()["preferred"] == "totp"
        assert "application d'authentification" in env["svc"].mailer.outbox[-1]["Subject"].lower()
        me = (await c.get("/auth/me", headers=h)).json()
        assert me["methods"]["totp"] is True and me["methods"]["preferred"] == "totp"
    # connexion : l'application est proposée d'abord, AUCUN e-mail envoyé
    async with env["client"]() as c:
        sent = len(env["svc"].mailer.outbox)
        flow = await login_password(c, env["svc"], USER, PWD)
        assert flow["method"] == "totp" and set(flow["methods"]) >= {"email", "totp"}
        assert len(env["svc"].mailer.outbox) == sent
        time.sleep(0)
        bad = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": "000000"})
        assert bad.status_code == 401
        r = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": mth.totp_now(secret, time.time() + 30)})
        assert r.status_code == 200, r.text
        claims = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
        assert {"pwd", "otp", "totp"} <= set(claims["amr"])
    # « Essayer une autre méthode » : e-mail
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], USER, PWD)
        sw = (await c.post("/auth/flow/method", json={"flow_id": flow["flow_id"], "method": "email"})).json()
        assert sw["method"] == "email"
        r = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": last_code(env["svc"])})
        assert r.status_code == 200 and "access_token" in r.json()


async def test_recovery_codes_single_use_limited_session(env, admin_creds):
    auth = SoftAuthenticator()
    token = await _admin_with_face(env, admin_creds, auth)
    h = {"Authorization": f"Bearer {token}"}
    async with env["client"]() as c:
        assert (await c.post("/auth/account/recovery-codes", headers=h)).status_code == 403
        start = (await c.post("/auth/stepup/start", headers=h, json={"action": "factors:add"})).json()
        step = (await c.post("/auth/stepup/verify", headers=h, json={"flow_id": start["flow_id"], "code": last_code(env["svc"]),
                                                                     "credential": auth.assert_(start["webauthn_options"])})).json()["step_up_token"]
        codes = (await c.post("/auth/account/recovery-codes", headers={**h, "X-Step-Up": step})).json()["codes"]
        assert len(codes) == 10 and len(set(codes)) == 10
    email, pwd = admin_creds
    async with env["client"]() as c:
        # téléphone perdu : mot de passe, puis « autre méthode » -> code de secours
        flow = await login_password(c, env["svc"], email, pwd)
        assert "recovery" in flow["methods"]
        assert (await c.post("/auth/recovery/verify", json={"flow_id": flow["flow_id"], "code": codes[0]})).status_code == 400   # méthode pas choisie
        await c.post("/auth/flow/method", json={"flow_id": flow["flow_id"], "method": "recovery"})
        assert (await c.post("/auth/recovery/verify", json={"flow_id": flow["flow_id"], "code": "AAAA-AAAA"})).status_code == 401
        r = await c.post("/auth/recovery/verify", json={"flow_id": flow["flow_id"], "code": codes[0].lower().replace("-", " ")})
        assert r.status_code == 200, r.text
        rec = r.json()["access_token"]
        claims = jwt.decode(rec, options={"verify_signature": False})
        assert set(claims["amr"]) == {"pwd", "recovery"}
        assert any("code de secours" in m["Subject"].lower() for m in env["svc"].mailer.outbox[-2:])
        hr = {"Authorization": f"Bearer {rec}"}
        # session LIMITÉE : aucune route d'administration, aucune double validation
        assert (await c.get("/auth/admin/users", headers=hr)).status_code == 403
        assert (await c.post("/auth/stepup/start", headers=hr, json={"action": "users:delete", "target": "x"})).status_code == 403
        # mais elle permet d'enregistrer le visage du nouveau téléphone, sans autre preuve
        assert (await register_passkey(c, rec, SoftAuthenticator())).status_code == 201
        assert (await c.get("/auth/me", headers=hr)).json()["methods"]["recovery_left"] == 9
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], email, pwd)
        await c.post("/auth/flow/method", json={"flow_id": flow["flow_id"], "method": "recovery"})
        again = await c.post("/auth/recovery/verify", json={"flow_id": flow["flow_id"], "code": codes[0]})
        assert again.status_code == 401                                              # usage unique


async def test_recovery_never_alone_and_unavailable_methods_refused(env):
    await make_user(env)
    async with env["client"]() as c:
        flow = await login_password(c, env["svc"], USER, PWD)
        assert flow["methods"] == ["email"]                                          # ni appli, ni codes configurés
        r = await c.post("/auth/flow/method", json={"flow_id": flow["flow_id"], "method": "totp"})
        assert r.status_code == 409
        r = await c.post("/auth/flow/method", json={"flow_id": flow["flow_id"], "method": "recovery"})
        assert r.status_code == 409
        # passkey directe : pas de « code de secours » sans mot de passe
        o = (await c.post("/auth/webauthn/login/options")).json()
        r = await c.post("/auth/flow/method", json={"flow_id": o["flow_id"], "method": "recovery"})
        assert r.status_code in (400, 409)
