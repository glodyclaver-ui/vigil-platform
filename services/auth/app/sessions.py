"""Ouverture, rotation et fermeture des sessions (jeton d'accès + cookie de rafraîchissement)."""
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .deps import DEVICE_COOKIE, REFRESH_COOKIE, ClientInfo, Services
from .models import RefreshToken, User, new_id, now_utc
from .schemas import TokenOut
from .security.tokens import hash_refresh_token, new_refresh_token


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def set_refresh_cookie(response: Response, svc: Services, token: str) -> None:
    # __Host- : impose Secure, Path=/ et aucun Domain → le cookie ne fuit vers aucun sous-domaine.
    response.set_cookie(REFRESH_COOKIE, token, max_age=svc.settings.refresh_ttl_days * 86400,
                        httponly=True, secure=True, samesite="strict", path="/")


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(REFRESH_COOKIE, path="/", secure=True, httponly=True, samesite="strict")


def ensure_device_cookie(response: Response, client: ClientInfo) -> bool:
    """Renvoie True si l'appareil est nouveau (aucun cookie d'appareil)."""
    if client.device_id.startswith("ua:"):
        response.set_cookie(DEVICE_COOKIE, secrets.token_urlsafe(18), max_age=365 * 86400,
                            httponly=True, secure=True, samesite="strict", path="/")
        return True
    return False


async def open_session(session: AsyncSession, svc: Services, response: Response, user: User,
                       amr: list[str], client: ClientInfo) -> TokenOut:
    family = new_id()
    raw = new_refresh_token()
    session.add(RefreshToken(user_id=user.id, family_id=family, token_hash=hash_refresh_token(raw, svc.settings.refresh_pepper),
                             amr=",".join(amr), ip=client.ip, user_agent=client.user_agent,
                             expires_at=now_utc() + timedelta(days=svc.settings.refresh_ttl_days)))
    await session.flush()
    set_refresh_cookie(response, svc, raw)
    access = svc.tokens.issue_access(user.id, user.email, [r.role for r in user.roles], amr, family)
    return TokenOut(access_token=access, expires_in=svc.settings.access_ttl_seconds)


async def revoke_family(session: AsyncSession, svc: Services, family_id: str) -> None:
    await session.execute(update(RefreshToken).where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
                          .values(revoked_at=now_utc()))
    # Les jetons d'accès déjà émis pour cette session sont refusés jusqu'à leur expiration.
    await svc.redis.set(f"revoked:sid:{family_id}", "1", ex=svc.settings.access_ttl_seconds + 60)


async def revoke_all_for_user(session: AsyncSession, svc: Services, user_id: str, keep_family: str | None = None) -> int:
    rows = await session.execute(select(RefreshToken.family_id).where(RefreshToken.user_id == user_id,
                                                                       RefreshToken.revoked_at.is_(None)).distinct())
    families = [f for f in rows.scalars() if f != keep_family]
    for f in families:
        await revoke_family(session, svc, f)
    return len(families)


class RotationResult:
    def __init__(self, token: TokenOut | None = None, reuse: bool = False, user: User | None = None, family: str = ""):
        self.token, self.reuse, self.user, self.family = token, reuse, user, family


async def rotate(session: AsyncSession, svc: Services, response: Response, raw: str, client: ClientInfo) -> RotationResult:
    digest = hash_refresh_token(raw, svc.settings.refresh_pepper)
    current = (await session.execute(select(RefreshToken).where(RefreshToken.token_hash == digest))).scalar_one_or_none()
    if current is None:
        return RotationResult()
    if current.revoked_at is not None or current.used_at is not None:
        # Un jeton déjà utilisé revient : il a été volé. On ferme toute la famille.
        await revoke_family(session, svc, current.family_id)
        return RotationResult(reuse=True, family=current.family_id)
    if _aware(current.expires_at) < now_utc():
        return RotationResult()
    user = await session.get(User, current.user_id)
    if user is None or not user.is_active:
        return RotationResult()
    current.used_at = now_utc()
    new_raw = new_refresh_token()
    session.add(RefreshToken(user_id=user.id, family_id=current.family_id,
                             token_hash=hash_refresh_token(new_raw, svc.settings.refresh_pepper), amr=current.amr,
                             ip=client.ip, user_agent=client.user_agent, expires_at=current.expires_at))
    await session.flush()
    set_refresh_cookie(response, svc, new_raw)
    access = svc.tokens.issue_access(user.id, user.email, [r.role for r in user.roles],
                                     [a for a in current.amr.split(",") if a], current.family_id)
    return RotationResult(token=TokenOut(access_token=access, expires_in=svc.settings.access_ttl_seconds), user=user,
                          family=current.family_id)
