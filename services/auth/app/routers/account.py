"""Espace « Sécurité de mon compte » : profil, sessions, historique, signalement."""
import json

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..deps import ClientInfo, Principal, Services, client_info, current_principal, db_session, services
from ..models import AuditLog, RecoveryCode, RefreshToken
from ..schemas import PreferredIn, ReportIn, TotpEnableIn
from ..security import methods as mth
from .auth import recovery_left
from ..sessions import revoke_all_for_user, revoke_family

router = APIRouter(prefix="/auth", tags=["account"])


@router.get("/me")
async def me(p: Principal = Depends(current_principal), session: AsyncSession = Depends(db_session)) -> dict:
    return {"id": p.user.id, "email": p.user.email, "display_name": p.user.display_name, "roles": p.roles,
            "permissions": sorted(p.permissions), "amr": p.amr,
            "must_enroll_passkey": not p.user.credentials,
            "methods": {"email": True, "totp": bool(p.user.totp_secret), "passkeys": len(p.user.credentials),
                        "recovery_left": await recovery_left(session, p.user.id), "preferred": p.user.preferred_method},
            "passkeys": [{"id": c.id, "name": c.name, "created_at": c.created_at.isoformat()} for c in p.user.credentials]}


@router.get("/account/sessions")
async def my_sessions(p: Principal = Depends(current_principal), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(RefreshToken).where(RefreshToken.user_id == p.user.id,
                                                              RefreshToken.revoked_at.is_(None),
                                                              RefreshToken.used_at.is_(None)))).scalars()
    return [{"session_id": r.family_id, "ip": r.ip, "user_agent": r.user_agent, "since": r.created_at.isoformat(),
             "current": r.family_id == p.session_id} for r in rows]


@router.delete("/account/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def close_session(session_id: str, p: Principal = Depends(current_principal), svc: Services = Depends(services),
                        session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info)) -> None:
    owned = (await session.execute(select(RefreshToken.id).where(RefreshToken.family_id == session_id,
                                                                  RefreshToken.user_id == p.user.id).limit(1))).first()
    if not owned:   # pas de fuite : une session d'un autre compte « n'existe pas »
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Session introuvable.")
    await revoke_family(session, svc, session_id)
    await svc.audit.append(session, action="session.close", outcome="success", actor_id=p.user.id,
                           actor_label=p.user.email, ip=client.ip, user_agent=client.user_agent, details={"session": session_id})
    await session.commit()


@router.get("/account/history")
async def my_history(p: Principal = Depends(current_principal), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(AuditLog).where(AuditLog.actor_id == p.user.id)
                                  .order_by(AuditLog.id.desc()).limit(100))).scalars()
    return [{"ts": e.ts.isoformat(), "action": e.action, "outcome": e.outcome, "ip": e.ip, "user_agent": e.user_agent,
             "details": json.loads(e.details)} for e in rows]


@router.post("/account/report")
async def report(body: ReportIn, p: Principal = Depends(current_principal), svc: Services = Depends(services),
                 session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info)) -> dict:
    """« Ce n'était pas moi » : ferme les autres sessions, journalise et alerte l'équipe sécurité."""
    closed = await revoke_all_for_user(session, svc, p.user.id, keep_family=p.session_id)
    entry = await svc.audit.append(session, action="account.report", outcome="alert", actor_id=p.user.id,
                                   actor_label=p.user.email, ip=client.ip, user_agent=client.user_agent,
                                   details={"reason": body.reason, "comment": body.comment, "sessions_closed": closed,
                                            "reported_session": body.session_id})
    await session.commit()
    await svc.redis.publish("vigil:events", json.dumps({"type": "security.report", "user": p.user.id, "audit_id": entry.id}))
    return {"reference": f"SIG-{entry.id:06d}", "sessions_closed": closed}


# ---------------------------------------------------------------- autres méthodes (comme chez Google)
def _strong(principal: Principal, step_up: str | None, svc: Services) -> None:
    """Ajouter, retirer ou régénérer une méthode exige une preuve forte récente (code + visage)."""
    from .webauthn import _may_add_factor
    if not _may_add_factor(principal, step_up, svc):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Confirme d'abord ton identité.", headers={"X-Step-Up-Required": "factors:add"})


async def _notice(svc, session, p: Principal, client: ClientInfo, action: str, subject: str, text: str, details=None):
    await svc.audit.append(session, action=action, outcome="success", actor_id=p.user.id, actor_label=p.user.email,
                           ip=client.ip, user_agent=client.user_agent, details=details or {})
    await session.commit()
    await svc.mailer.send_notice(p.user.email, subject, f"{text} ({client.user_agent[:80]}, {client.ip}). "
                                 "Si ce n'était pas toi, utilise « Ce n'était pas moi » dans Vigil.")


@router.post("/account/totp/setup")
async def totp_setup(p: Principal = Depends(current_principal), svc: Services = Depends(services)) -> dict:
    """Prépare l'application d'authentification : secret en attente 10 minutes, rien n'est activé."""
    secret = mth.new_secret()
    await svc.redis.set(f"totp:pending:{p.user.id}", secret, ex=600)
    uri = mth.otpauth_uri(secret, p.user.email)
    return {"secret": secret, "uri": uri, "qr": mth.qr_matrix(uri), "expires_in": 600}


@router.post("/account/totp/enable")
async def totp_enable(body: TotpEnableIn, p: Principal = Depends(current_principal), x_step_up: str | None = Header(default=None),
                      svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                      client: ClientInfo = Depends(client_info)) -> dict:
    _strong(p, x_step_up, svc)
    secret = await svc.redis.get(f"totp:pending:{p.user.id}")
    if not secret:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Configuration expirée. Recommence.")
    secret = secret.decode() if isinstance(secret, bytes) else secret
    step = mth.totp_check(secret, body.code, None)
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Code incorrect : vérifie l'heure du téléphone et réessaie.")
    await svc.redis.delete(f"totp:pending:{p.user.id}")
    p.user.totp_secret = mth.seal_secret(secret, p.user.id, svc.settings.otp_hmac_key)
    p.user.totp_last_step = step
    p.user.preferred_method = "totp"
    await _notice(svc, session, p, client, "factor.add", "Application d'authentification ajoutée à ton compte Vigil",
                  "Une application d'authentification vient d'être activée", {"type": "totp"})
    return {"totp": True, "preferred": "totp"}


@router.delete("/account/totp")
async def totp_disable(p: Principal = Depends(current_principal), x_step_up: str | None = Header(default=None),
                       svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                       client: ClientInfo = Depends(client_info)) -> dict:
    _strong(p, x_step_up, svc)
    p.user.totp_secret, p.user.totp_last_step, p.user.preferred_method = None, None, "email"
    await _notice(svc, session, p, client, "factor.remove", "Application d'authentification retirée de ton compte Vigil",
                  "L'application d'authentification vient d'être retirée", {"type": "totp"})
    return {"totp": False, "preferred": "email"}


@router.post("/account/recovery-codes")
async def recovery_codes(p: Principal = Depends(current_principal), x_step_up: str | None = Header(default=None),
                         svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                         client: ClientInfo = Depends(client_info)) -> dict:
    """Nouveaux codes de secours : les anciens sont grillés. Montrés UNE seule fois."""
    _strong(p, x_step_up, svc)
    codes = mth.new_recovery_codes()
    await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == p.user.id))
    for c in codes:
        session.add(RecoveryCode(user_id=p.user.id, digest=mth.recovery_digest(c, p.user.id, svc.settings.otp_hmac_key)))
    await _notice(svc, session, p, client, "factor.recovery_codes", "Nouveaux codes de secours pour ton compte Vigil",
                  "De nouveaux codes de secours viennent d'être créés ; les anciens ne fonctionnent plus", {"count": len(codes)})
    return {"codes": codes}


@router.put("/account/preferred")
async def preferred(body: PreferredIn, p: Principal = Depends(current_principal), svc: Services = Depends(services),
                    session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info)) -> dict:
    if body.method == "totp" and not p.user.totp_secret:
        raise HTTPException(status.HTTP_409_CONFLICT, "Active d'abord l'application d'authentification.")
    p.user.preferred_method = body.method
    await svc.audit.append(session, action="account.preferred", outcome="success", actor_id=p.user.id, actor_label=p.user.email,
                           ip=client.ip, user_agent=client.user_agent, details={"method": body.method})
    await session.commit()
    return {"preferred": body.method}
