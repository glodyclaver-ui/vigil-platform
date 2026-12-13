import base64
import json
import time
import uuid

import httpx
import jwt
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fakeredis import aioredis
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from app.audit import AuditService
from app.authz import AuthClient
from app.config import Settings
from app.db import Base, make_sessionmaker
from app.deps import Services
from app.main import create_app
from app.models import AccessProfile, Device, Setting
from app.vault import VaultWriter

ISSUER = "https://vigil.test"


def b64pem(key, private: bool) -> str:
    if private:
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    else:
        pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(pem).decode()


class FakeAuth:
    """Simule Vigil Sécurité : clé de signature, JWKS, et droits ACTUELS de chaque utilisateur."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.kid = "k1"
        self.users: dict[str, dict] = {}
        self.revoked: set[str] = set()

    def jwks(self) -> dict:
        x = base64.urlsafe_b64encode(self.key.public_key().public_bytes(serialization.Encoding.Raw,
                                                                         serialization.PublicFormat.Raw)).rstrip(b"=").decode()
        return {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": self.kid, "alg": "EdDSA", "use": "sig"}]}

    def user(self, roles, permissions, amr=("pwd", "otp", "webauthn")) -> str:
        uid = str(uuid.uuid4())
        self.users[uid] = {"id": uid, "email": f"{uid[:6]}@vigil-demo.fr", "roles": list(roles),
                           "permissions": sorted(permissions), "amr": list(amr)}
        return uid

    def token(self, uid, aud="vigil", key=None, alg="EdDSA", **extra) -> str:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": aud, "sub": uid, "iat": now, "exp": now + 300, "jti": str(uuid.uuid4()),
                  "sid": "s-" + uid[:6], "amr": self.users[uid]["amr"], **extra}
        return jwt.encode(claims, key or self.key, algorithm=alg, headers={"kid": self.kid})

    def stepup(self, uid, act, tgt, amr=("otp", "webauthn"), **kw) -> str:
        return self.token(uid, aud="vigil-stepup", act=act, tgt=tgt, amr=list(amr), **kw)

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json=self.jwks())
        if request.url.path == "/auth/me":
            tok = request.headers.get("authorization", "")[7:]
            try:
                claims = jwt.decode(tok, self.key.public_key(), algorithms=["EdDSA"], audience="vigil", issuer=ISSUER)
            except jwt.PyJWTError:
                return httpx.Response(401)
            uid = claims["sub"]
            if uid not in self.users or uid in self.revoked:
                return httpx.Response(401)
            return httpx.Response(200, json=self.users[uid])
        return httpx.Response(404)


@pytest_asyncio.fixture
async def env():
    fa = FakeAuth()
    vault_priv = X25519PrivateKey.generate()
    settings = Settings(database_url="sqlite+aiosqlite://", redis_url="redis://x", auth_issuer=ISSUER,
                        auth_internal_url="http://auth", vault_public_key_pem_b64=b64pem(vault_priv, False),
                        vault_private_key_pem_b64=b64pem(vault_priv, True), audit_hmac_key="k" * 32)
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    redis = aioredis.FakeRedis(decode_responses=True)
    svc = Services(settings=settings, sessions=make_sessionmaker(engine), redis=redis,
                   auth=AuthClient("http://auth", ISSUER, httpx.AsyncClient(transport=httpx.MockTransport(fa.handler))),
                   vault=VaultWriter(settings.vault_public_key_pem_b64), audit=AuditService(settings.audit_hmac_key))
    async with svc.sessions() as s:
        s.add(Setting(key="allowed_ranges", value={"ranges": ["10.99.0.0/24"]}))
        prof = AccessProfile(id="p1", name="Labo", snmp_user="vigil-mon", snmp_secret=b"x")
        s.add(prof)
        s.add(Device(id="d1", name="sw-coeur", ip="10.99.0.12", profile_id="p1", chassis_id="52:54:00:99:00:12"))
        await s.commit()
    app = create_app(svc)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://vigil.test") as client:
        yield type("Env", (), {"client": client, "auth": fa, "svc": svc, "redis": redis, "settings": settings,
                               "vault_priv": vault_priv})


def H(token, stepup=None) -> dict:
    h = {"Authorization": f"Bearer {token}"}
    if stepup:
        h["X-Step-Up"] = stepup
    return h


async def fake_collector(redis, result: dict, kind: str = "test"):
    """Répond à la prochaine tâche comme le ferait le collecteur."""
    raw = await redis.lpop("reseau:jobs")
    job = json.loads(raw)
    assert job["kind"] == kind
    await redis.set(f"reseau:job:{job['job_id']}", json.dumps(result))
    return job
