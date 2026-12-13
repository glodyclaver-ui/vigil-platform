"""Supervision : vue d'ensemble, séries de mesures, alertes, flux en direct (WebSocket)."""
import asyncio
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..authz import Principal, require
from ..deps import Services, client_meta, db_session, services
from ..models import Alert, Device, now_utc

router = APIRouter(prefix="/reseau", tags=["supervision"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.get("/overview")
async def overview(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> dict:
    devices = (await session.execute(select(Device))).scalars().all()
    open_alerts = (await session.execute(select(Alert.severity, func.count()).where(Alert.closed_at.is_(None))
                                         .group_by(Alert.severity))).all()
    lats = [d.latency_ms for d in devices if d.latency_ms is not None]
    return {"devices": len(devices), "up": sum(d.state == "up" for d in devices),
            "down": sum(d.state == "down" for d in devices), "unknown": sum(d.state == "unknown" for d in devices),
            "latency_avg_ms": round(sum(lats) / len(lats), 2) if lats else None,
            "alerts_open": {s: n for s, n in open_alerts}}


@router.get("/devices/{device_id}/metrics")
async def metrics(device_id: str, points: int = Query(default=120, ge=1, le=360), _: Principal = Depends(require("net:read")),
                  svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    if await session.get(Device, device_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Équipement introuvable.")
    raw = await svc.redis.lrange(f"m:{device_id}", -points, -1)
    return {"device": device_id, "points": [json.loads(r) for r in raw]}


@router.get("/alerts")
async def alerts(open_only: bool = True, _: Principal = Depends(require("net:read")),
                 session: AsyncSession = Depends(db_session)) -> list[dict]:
    q = select(Alert, Device.name).join(Device, Alert.device_id == Device.id).order_by(Alert.opened_at.desc()).limit(200)
    if open_only:
        q = q.where(Alert.closed_at.is_(None))
    return [{"id": a.id, "device": a.device_id, "device_name": name, "kind": a.kind, "severity": a.severity,
             "message": a.message, "opened_at": a.opened_at.isoformat(),
             "closed_at": a.closed_at.isoformat() if a.closed_at else None,
             "acked_by": a.acked_by or None} for a, name in (await session.execute(q)).all()]


@router.post("/alerts/{alert_id}/ack")
async def ack(alert_id: int, request: Request, p: Principal = Depends(require("net:alerts:ack")),
              svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    a = await session.get(Alert, alert_id)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alerte introuvable.")
    if not a.acked_by:
        a.acked_by, a.acked_at = p.email, now_utc()
        ip, ua = client_meta(request)
        await svc.audit.append(session, action="alert.ack", outcome="success", actor_id=p.user_id, actor_label=p.email,
                               ip=ip, user_agent=ua, details={"alert": alert_id})
        await session.commit()
    return {"id": a.id, "acked_by": a.acked_by}


@router.websocket("/live")
async def live(ws: WebSocket) -> None:
    """Flux en direct. Le navigateur ne peut pas poser d'en-tête sur un WebSocket : le jeton est
    envoyé dans le PREMIER message (jamais dans l'URL, qui finit dans les journaux)."""
    svc = ws.app.state.services
    origin = ws.headers.get("origin", "")
    if origin and svc.settings.auth_issuer and origin.rstrip("/") != svc.settings.auth_issuer.rstrip("/"):
        await ws.close(code=4403)            # autre site : refus (détournement de WebSocket)
        return
    await ws.accept()
    try:
        first = json.loads(await asyncio.wait_for(ws.receive_text(), timeout=5))
        p = await svc.auth.principal(str(first.get("token", "")))
        if "net:read" not in p.permissions:
            raise HTTPException(status.HTTP_403_FORBIDDEN)
    except Exception:
        await ws.close(code=4401)
        return
    await ws.send_text(json.dumps({"type": "hello", "user": p.email}))
    pubsub = svc.redis.pubsub()
    await pubsub.subscribe("reseau:live")
    try:
        while True:
            msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if msg and msg.get("type") == "message":
                await ws.send_text(msg["data"] if isinstance(msg["data"], str) else msg["data"].decode())
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        await pubsub.unsubscribe("reseau:live")
        await pubsub.aclose()
