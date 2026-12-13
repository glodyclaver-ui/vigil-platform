"""Espace admin : chaque route vérifie la permission côté serveur ; les actions critiques
exigent en plus la double validation (code + visage) liée à l'action et à sa cible."""
import json

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..deps import ClientInfo, Principal, Services, client_info, db_session, require_permission, services
from ..models import AuditLog, Role, User, UserRole
from ..schemas import RolesIn
from ..security.audit import verify_chain
from ..sessions import revoke_all_for_user

router = APIRouter(prefix="/auth/admin", tags=["admin"])


@router.get("/users")
async def list_users(p: Principal = Depends(require_permission("users:read")),
                     session: AsyncSession = Depends(db_session)) -> list[dict]:
    users = (await session.execute(select(User).order_by(User.created_at))).scalars()
    return [{"id": u.id, "email": u.email, "roles": [r.role for r in u.roles], "active": u.is_active,
             "passkeys": len(u.credentials)} for u in users]


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(user_id: str, p: Principal = Depends(require_permission("users:delete", target_param="user_id")),
                      svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                      client: ClientInfo = Depends(client_info)) -> None:
    if user_id == p.user.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Impossible de supprimer son propre compte ici.")
    target = await session.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Utilisateur introuvable.")
    await revoke_all_for_user(session, svc, user_id)
    email = target.email
    await session.delete(target)
    await svc.audit.append(session, action="admin.user.delete", outcome="success", actor_id=p.user.id,
                           actor_label=p.user.email, ip=client.ip, user_agent=client.user_agent,
                           details={"target": user_id, "email": email})
    await session.commit()


@router.put("/users/{user_id}/roles")
async def set_roles(user_id: str, body: RolesIn, p: Principal = Depends(require_permission("roles:write", target_param="user_id")),
                    svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                    client: ClientInfo = Depends(client_info)) -> dict:
    target = await session.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Utilisateur introuvable.")
    known = set((await session.execute(select(Role.name))).scalars())
    wanted = set(body.roles)
    if not wanted <= known:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Rôles inconnus : {sorted(wanted - known)}")
    before = sorted(r.role for r in target.roles)
    await session.execute(delete(UserRole).where(UserRole.user_id == user_id))
    for r in sorted(wanted):
        session.add(UserRole(user_id=user_id, role=r))
    await svc.audit.append(session, action="admin.roles.set", outcome="success", actor_id=p.user.id,
                           actor_label=p.user.email, ip=client.ip, user_agent=client.user_agent,
                           details={"target": user_id, "before": before, "after": sorted(wanted)})
    await session.commit()
    return {"id": user_id, "roles": sorted(wanted)}


@router.post("/users/{user_id}/sessions/revoke")
async def revoke_sessions(user_id: str, p: Principal = Depends(require_permission("sessions:revoke")),
                          svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                          client: ClientInfo = Depends(client_info)) -> dict:
    n = await revoke_all_for_user(session, svc, user_id)
    await svc.audit.append(session, action="admin.sessions.revoke", outcome="success", actor_id=p.user.id,
                           actor_label=p.user.email, ip=client.ip, user_agent=client.user_agent,
                           details={"target": user_id, "count": n})
    await session.commit()
    return {"revoked": n}


@router.get("/audit")
async def audit_entries(limit: int = Query(100, ge=1, le=500), action: str | None = Query(None, max_length=80),
                        p: Principal = Depends(require_permission("audit:read")),
                        session: AsyncSession = Depends(db_session)) -> list[dict]:
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if action:
        q = q.where(AuditLog.action == action)
    return [{"id": e.id, "ts": e.ts.isoformat(), "module": e.module, "action": e.action, "outcome": e.outcome,
             "actor": e.actor_label, "ip": e.ip, "user_agent": e.user_agent, "details": json.loads(e.details)}
            for e in (await session.execute(q)).scalars()]


@router.get("/audit/verify")
async def audit_verify(p: Principal = Depends(require_permission("audit:read")), svc: Services = Depends(services),
                       session: AsyncSession = Depends(db_session)) -> dict:
    report = await verify_chain(session, svc.settings.audit_hmac_key)
    return {"intact": report.ok, "checked": report.checked, "broken_at": report.broken_at, "reason": report.reason}
