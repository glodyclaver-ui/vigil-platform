"""Jetons : JWT courts signés en EdDSA (Ed25519) + jetons de rafraîchissement opaques.

- Les autres modules (Réseau, Sauvegardes) vérifient les JWT avec la clé publique (JWKS),
  sans jamais connaître la clé privée.
- Le jeton de « double validation » (step-up) est lié à une action et à une cible précises.
"""
import base64
import hashlib
import hmac
import secrets
import time
import uuid
from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ACCESS_AUDIENCE = "vigil"
STEPUP_AUDIENCE = "vigil-stepup"


@dataclass(frozen=True)
class SigningKey:
    private: Ed25519PrivateKey
    public: Ed25519PublicKey
    kid: str

    @classmethod
    def from_pem_b64(cls, value: str) -> "SigningKey":
        pem = base64.b64decode(value)
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("SIGNING_KEY_PEM_B64 doit être une clé Ed25519")
        pub = key.public_key()
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        kid = hashlib.sha256(raw).hexdigest()[:16]
        return cls(private=key, public=pub, kid=kid)

    def jwk(self) -> dict:
        raw = self.public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": self.kid, "alg": "EdDSA", "use": "sig"}


class TokenError(Exception):
    pass


class TokenService:
    def __init__(self, key: SigningKey, issuer: str, access_ttl: int, stepup_ttl: int):
        self.key, self.issuer, self.access_ttl, self.stepup_ttl = key, issuer, access_ttl, stepup_ttl

    def _encode(self, claims: dict) -> str:
        return jwt.encode(claims, self.key.private, algorithm="EdDSA", headers={"kid": self.key.kid})

    def issue_access(self, user_id: str, email: str, roles: list[str], amr: list[str], session_id: str) -> str:
        now = int(time.time())
        return self._encode({
            "iss": self.issuer, "aud": ACCESS_AUDIENCE, "sub": user_id, "email": email,
            "roles": roles, "amr": amr, "sid": session_id,
            "iat": now, "nbf": now, "exp": now + self.access_ttl, "jti": str(uuid.uuid4()),
        })

    def issue_stepup(self, user_id: str, action: str, target: str, amr: list[str]) -> str:
        now = int(time.time())
        return self._encode({
            "iss": self.issuer, "aud": STEPUP_AUDIENCE, "sub": user_id,
            "act": action, "tgt": target, "amr": amr,
            "iat": now, "exp": now + self.stepup_ttl, "jti": str(uuid.uuid4()),
        })

    def decode(self, token: str, audience: str) -> dict:
        try:
            # algorithms épinglé : refuse "none" et toute substitution d'algorithme
            return jwt.decode(token, self.key.public, algorithms=["EdDSA"], audience=audience,
                              issuer=self.issuer, options={"require": ["exp", "iat", "sub", "aud", "iss"]})
        except jwt.PyJWTError as exc:
            raise TokenError(str(exc)) from exc


def new_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str, pepper: str) -> str:
    return hmac.new(pepper.encode(), token.encode(), hashlib.sha256).hexdigest()
