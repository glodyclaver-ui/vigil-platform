"""Dépendances communes : services, identité de la requête, contrôle d'accès côté serveur."""
import ipaddress
from dataclasses import dataclass, field

from fastapi import Depends, Header, HTTPException, Request, status
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .config import Settings
from .mail import Mailer
from .models import RolePermission, User
from .security.audit import AuditService
from .security.otp import OtpService
from .security.ratelimit import BruteForceGuard, Scopes
from .security.rbac import CRITICAL, STRONG_AUTH_ROLES
from .security.tokens import ACCESS_AUDIENCE, STEPUP_AUDIENCE, TokenError, TokenService

DEVICE_COOKIE = "__Host-vigil_dev"
REFRESH_COOKIE = "__Host-vigil_rt"


@dataclass
class Services:
    settings: Settings
    sessions: async_sessionmaker[AsyncSession]
    redis: Redis
    tokens: TokenService
    otp: OtpService
    guard: BruteForceGuard
    audit: AuditService
    mailer: Mailer


def services(request: Request) -> Services:
    return request.app.state.services


async def db_session(svc: Services = Depends(services)):
    async with svc.sessions() as session:
        yield session


@dataclass
class ClientInfo:
    ip: str
    user_agent: str
    device_id: str


def client_info(request: Request, svc: Services = Depends(services)) -> ClientInfo:
    peer = request.client.host if request.client else "inconnue"
    ip = peer
    # X-Forwarded-For n'est cru que s'il vient de Caddy (réseau interne) : sinon falsifiable.
    try:
        peer_addr = ipaddress.ip_address(peer)
        trusted = any(peer_addr in ipaddress.ip_network(c) for c in svc.settings.trusted_proxy_cidrs)
    except ValueError:
        trusted = False
    fwd = request.headers.get("x-forwarded-for")
    if trusted and fwd:
        candidate = fwd.split(",")[-1].strip()
        try:
            ip = str(ipaddress.ip_address(candidate))
        except ValueError:
            ip = peer
    ua = request.headers.get("user-agent", "")[:255]
    device = request.cookies.get(DEVICE_COOKIE) or f"ua:{ua}"
    return ClientInfo(ip=ip, user_agent=ua, device_id=device)


def scopes_for(account: str, client: ClientInfo) -> Scopes:
    return Scopes(account=account, ip=client.ip, device=client.device_id)


@dataclass
class Principal:
    user: User
    roles: list[str]
    permissions: set[str]
    amr: list[str]
    session_id: str
    claims: dict = field(default_factory=dict)


async def permissions_of(session: AsyncSession, roles: list[str]) -> set[str]:
    if not roles:
        return set()
    rows = await session.execute(select(RolePermission.permission).where(RolePermission.role.in_(roles)))
    return set(rows.scalars())


async def current_principal(
    authorization: str | None = Header(default=None),
    svc: Services = Depends(services),
    session: AsyncSession = Depends(db_session),
) -> Principal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentification requise.", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = svc.tokens.decode(authorization[7:].strip(), ACCESS_AUDIENCE)
    except TokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton invalide ou expiré.", headers={"WWW-Authenticate": "Bearer"})
    # Session révoquée (déconnexion, signalement, réutilisation de jeton détectée) : refus immédiat.
    if await svc.redis.exists(f"revoked:sid:{claims.get('sid')}"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session fermée.", headers={"WWW-Authenticate": "Bearer"})
    user = await session.get(User, claims["sub"])
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Compte indisponible.")
    roles = [r.role for r in user.roles]           # relu en base, pas dans le jeton
    perms = await permissions_of(session, roles)
    return Principal(user=user, roles=roles, permissions=perms, amr=claims.get("amr", []),
                     session_id=claims.get("sid", ""), claims=claims)


def require_permission(permission: str, target_param: str | None = None):
    """Vérifie la permission côté serveur ; pour une action critique, exige aussi le jeton de
    double validation (code + visage) lié à CETTE action et à CETTE cible."""

    async def checker(
        request: Request,
        principal: Principal = Depends(current_principal),
        x_step_up: str | None = Header(default=None),
        svc: Services = Depends(services),
    ) -> Principal:
        if permission not in principal.permissions:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission refusée.")
        if set(principal.roles) & STRONG_AUTH_ROLES and "webauthn" not in principal.amr:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Connexion avec reconnaissance faciale requise pour l'administration.",
                                headers={"X-Passkey-Required": "1"})
        if permission in CRITICAL:
            if not x_step_up:
                raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation requise.",
                                    headers={"X-Step-Up-Required": permission})
            try:
                claims = svc.tokens.decode(x_step_up, STEPUP_AUDIENCE)
            except TokenError:
                raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation expirée.")
            target = str(request.path_params.get(target_param, "")) if target_param else ""
            if claims["sub"] != principal.user.id or claims.get("act") != permission or claims.get("tgt", "") != target:
                raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation non valable pour cette action.")
            if not {"otp", "webauthn"} <= set(claims.get("amr", [])):
                raise HTTPException(status.HTTP_403_FORBIDDEN, "Code et visage exigés.")
            # usage unique du jeton de double validation
            if not await svc.redis.set(f"stepup:used:{claims['jti']}", "1", nx=True, ex=svc.settings.stepup_ttl_seconds):
                raise HTTPException(status.HTTP_403_FORBIDDEN, "Double validation déjà utilisée.")
        return principal

    return checker


def require_same_origin(request: Request, svc: Services = Depends(services)) -> None:
    """Protection CSRF des routes qui s'appuient sur un cookie (refresh, logout).

    Le cookie est déjà SameSite=Strict ; on vérifie en plus l'origine de la requête.
    """
    origin = request.headers.get("origin")
    fetch_site = request.headers.get("sec-fetch-site")
    if origin is not None and origin != svc.settings.public_origin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Origine refusée.")
    if origin is None and fetch_site not in (None, "same-origin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Origine refusée.")
