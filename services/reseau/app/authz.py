"""Contrôle d'accès de Vigil Réseau, appuyé sur Vigil Sécurité.

1. La signature du jeton est vérifiée ICI, avec la clé publique publiée par Vigil Sécurité
   (EdDSA imposé, émetteur et audience contrôlés) : un jeton forgé ne passe jamais.
2. Les droits ne sont PAS lus dans le jeton : ils sont redemandés à Vigil Sécurité à chaque
   requête (/auth/me). Retirer un rôle ou fermer une session prend effet immédiatement.
3. Une action critique exige en plus un jeton de double validation (code + visage) émis
   pour CETTE action et CETTE cible, utilisable une seule fois.
"""
import time
from dataclasses import dataclass, field

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, status
from jwt import PyJWK

ACCESS_AUDIENCE = "vigil"
STEPUP_AUDIENCE = "vigil-stepup"
STRONG_AUTH_ROLES = {"admin", "superadmin"}     # mêmes règles que Vigil Sécurité


@dataclass
class Principal:
    user_id: str
    email: str
    roles: list[str]
    permissions: set[str]
    amr: list[str]
    token: str = field(repr=False, default="")


class AuthClient:
    """Clés publiques (JWKS) et droits actuels, obtenus auprès de Vigil Sécurité."""

    def __init__(self, base_url: str, issuer: str, http: httpx.AsyncClient | None = None):
        self.base_url = base_url.rstrip("/")
        self.issuer = issuer
        self.http = http or httpx.AsyncClient(timeout=5.0)
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at = 0.0

    async def _refresh(self, force: bool = False) -> None:
        """Clés gardées 5 min ; un « kid » inconnu force un rechargement, au plus toutes les 30 s
        (un flot de faux jetons ne peut pas faire marteler Vigil Sécurité)."""
        age = time.monotonic() - self._fetched_at
        if self._keys and age < (30 if force else 300):
            return
        r = await self.http.get(f"{self.base_url}/.well-known/jwks.json")
        r.raise_for_status()
        keys = {}
        for k in r.json().get("keys", []):
            if k.get("kty") == "OKP" and k.get("crv") == "Ed25519" and k.get("kid"):
                keys[k["kid"]] = PyJWK(k, algorithm="EdDSA")
        self._keys = keys
        self._fetched_at = time.monotonic()

    async def verify(self, token: str, audience: str) -> dict:
        try:
            kid = jwt.get_unverified_header(token).get("kid", "")
        except jwt.PyJWTError:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton invalide.")
        await self._refresh()
        if kid not in self._keys:
            await self._refresh(force=True)
        key = self._keys.get(kid)
        if key is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton invalide.")
        try:
            return jwt.decode(token, key.key, algorithms=["EdDSA"], audience=audience, issuer=self.issuer,
                              options={"require": ["exp", "iat", "sub", "aud", "iss"]})
        except jwt.PyJWTError:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton invalide ou expiré.")

    async def current_rights(self, token: str) -> dict:
        r = await self.http.get(f"{self.base_url}/auth/me", headers={"Authorization": f"Bearer {token}"})
        if r.status_code == 401:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session fermée ou expirée.")
        if r.status_code != 200:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Vigil Sécurité indisponible.")
        return r.json()

    async def principal(self, token: str) -> Principal:
        claims = await self.verify(token, ACCESS_AUDIENCE)
        me = await self.current_rights(token)
        if me.get("id") != claims["sub"]:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton incohérent.")
        return Principal(user_id=claims["sub"], email=me.get("email", ""), roles=list(me.get("roles", [])),
                         permissions=set(me.get("permissions", [])), amr=list(me.get("amr", [])), token=token)


def _svc(request: Request):
    return request.app.state.services


async def current_principal(request: Request) -> Principal:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentification requise.", headers={"WWW-Authenticate": "Bearer"})
    return await _svc(request).auth.principal(auth[7:].strip())


def require(permission: str):
    async def checker(p: Principal = Depends(current_principal)) -> Principal:
        if permission not in p.permissions:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission refusée.")
        if set(p.roles) & STRONG_AUTH_ROLES and "webauthn" not in p.amr:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Connexion avec reconnaissance faciale requise pour l'administration.",
                                headers={"X-Passkey-Required": "1"})
        return p
    return checker


async def consume_stepup(request: Request, p: Principal, action: str, target: str) -> None:
    """Double validation : code + visage, pour cette action et cette cible, une seule fois."""
    token = request.headers.get("x-step-up", "")
    if not token:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation requise.",
                            headers={"X-Step-Up-Required": action, "X-Step-Up-Target": target})
    svc = _svc(request)
    try:
        claims = await svc.auth.verify(token, STEPUP_AUDIENCE)
    except HTTPException:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation expirée ou invalide.")
    if claims["sub"] != p.user_id or claims.get("act") != action or claims.get("tgt", "") != target:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation non valable pour cette action.")
    if not {"otp", "webauthn"} <= set(claims.get("amr", [])):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Code et visage exigés.")
    # même clé que Vigil Sécurité : un jeton consommé ici ne peut plus servir ailleurs
    ttl = max(1, int(claims.get("exp", 0) - time.time()) + 5)
    if not await svc.redis.set(f"stepup:used:{claims['jti']}", "1", nx=True, ex=ttl):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation déjà utilisée.")
