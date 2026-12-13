"""Banc d'essai : base SQLite en mémoire, Redis simulé, e-mails capturés, authentificateur WebAuthn logiciel."""
import base64
import hashlib
import json
import os
import re
import struct

import cbor2
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fakeredis import FakeAsyncRedis
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import make_sessionmaker
from app.main import build_services, create_app
from app.migrate import migrate

ORIGIN = "https://localhost:8443"
ADMIN_EMAIL, ADMIN_PASSWORD = "admin@vigil-demo.fr", "Admin-Password-For-Tests-42"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class SoftAuthenticator:
    """Authentificateur FIDO2 logiciel (ES256, attestation « none ») : produit de vraies signatures."""

    def __init__(self, rp_id: str = "localhost", origin: str = ORIGIN):
        self.rp_id, self.origin = rp_id, origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.count = 0

    def _cose(self) -> bytes:
        n = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}).encode()

    def register(self, options: dict) -> dict:
        rp_hash = hashlib.sha256(self.rp_id.encode()).digest()
        flags = 0x01 | 0x04 | 0x40   # présence + vérification (visage) + données de clé
        att = bytes(16) + struct.pack(">H", len(self.cred_id)) + self.cred_id + self._cose()
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", self.count) + att
        cd = self._client_data("webauthn.create", options["challenge"])
        att_obj = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att_obj)}}

    def assert_(self, options: dict, uv: bool = True) -> dict:
        self.count += 1
        rp_hash = hashlib.sha256(self.rp_id.encode()).digest()
        flags = 0x01 | (0x04 if uv else 0)
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", self.count)
        cd = self._client_data("webauthn.get", options["challenge"])
        sig = self.key.sign(auth_data + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(auth_data),
                             "signature": b64u(sig), "userHandle": None}}


def _settings() -> Settings:
    pem = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption())
    return Settings(app_env="test", public_origin=ORIGIN, webauthn_rp_id="localhost",
                    database_url="sqlite+aiosqlite://", redis_url="redis://unused",
                    signing_key_pem_b64=base64.b64encode(pem).decode(), otp_hmac_key="k-otp",
                    refresh_pepper="k-pepper", audit_hmac_key="k-audit")


@pytest_asyncio.fixture
async def env():
    settings = _settings()
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    await migrate(engine, ADMIN_EMAIL, ADMIN_PASSWORD)
    redis = FakeAsyncRedis(decode_responses=True)
    svc = build_services(settings, redis=redis, sessions=make_sessionmaker(engine))
    svc.mailer.outbox = []
    app = create_app(svc)

    def client(ip: str = "203.0.113.10", peer: str = "127.0.0.1", ua: str = "pytest-navigateur") -> AsyncClient:
        # peer = adresse vue par l'API (Caddy en interne) ; ip = vraie IP du visiteur transmise par Caddy
        return AsyncClient(transport=ASGITransport(app=app, client=(peer, 50000)), base_url=ORIGIN,
                           headers={"X-Forwarded-For": ip, "User-Agent": ua, "Origin": ORIGIN})

    yield {"app": app, "svc": svc, "client": client, "engine": engine, "redis": redis}
    await engine.dispose()


def last_code(svc) -> str:
    body = svc.mailer.outbox[-1].get_content()
    return re.search(r"\b(\d{6})\b", body).group(1)


async def login_password(c: AsyncClient, svc, email: str, password: str) -> dict:
    r = await c.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


async def full_login(c: AsyncClient, svc, email: str, password: str, authenticator: SoftAuthenticator | None = None) -> str:
    flow = await login_password(c, svc, email, password)
    r = await c.post("/auth/otp/verify", json={"flow_id": flow["flow_id"], "code": last_code(svc)})
    assert r.status_code == 200, r.text
    data = r.json()
    if data.get("next") == "webauthn":
        assert authenticator is not None
        o = (await c.post("/auth/webauthn/flow/options", json={"flow_id": data["flow_id"]})).json()
        r = await c.post("/auth/webauthn/flow/verify", json={"flow_id": data["flow_id"], "credential": authenticator.assert_(o["options"])})
        assert r.status_code == 200, r.text
        data = r.json()
    return data["access_token"]


async def register_passkey(c: AsyncClient, token: str, authenticator: SoftAuthenticator, step_up: str | None = None):
    h = {"Authorization": f"Bearer {token}"}
    opts = (await c.post("/auth/webauthn/register/options", headers=h)).json()
    if step_up:
        h["X-Step-Up"] = step_up
    return await c.post("/auth/webauthn/register/verify", headers=h,
                        json={"credential": authenticator.register(opts), "name": "Téléphone de test"})


@pytest.fixture
def admin_creds():
    return ADMIN_EMAIL, ADMIN_PASSWORD
