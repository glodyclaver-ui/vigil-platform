"""Vigil Sauvegardes : versions, comparaison, conformité, restauration, déploiement de masse.

L'API ne voit jamais une configuration en clair : le texte complet est scellé pour le collecteur ;
ici, seulement la version masquée (secrets remplacés par une empreinte). Toute modification d'un
équipement passe par le collecteur, avec un minuteur de retour arrière côté équipement.
"""
import re

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import jobs
from ..authz import Principal, consume_stepup, require
from ..deps import Services, db_session, services
from ..models import AccessProfile, BackupVersion, ComplianceRule, Deployment, Device, Restore, Setting, now_utc
from ..sauvegardes import texte
from ..schemas import BackupRunIn, BackupSettingsIn, DeploymentIn, RestoreIn, RuleIn, RulePatchIn
from .inventory import _audit

router = APIRouter(prefix="/sauvegardes", tags=["sauvegardes"])
RESTORE = "bak:restore"          # action critique (code + visage)
UNPROC = status.HTTP_422_UNPROCESSABLE_CONTENT
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _404(what: str):
    raise HTTPException(status.HTTP_404_NOT_FOUND, f"{what} introuvable.")


def v_out(v: BackupVersion, with_text: bool = False) -> dict:
    out = {"id": v.id, "device_id": v.device_id, "taken_at": v.taken_at.isoformat(), "sha256": v.sha256, "size": v.size,
           "lines": v.lines, "trigger": v.trigger, "taken_by": v.taken_by or None, "outside_vigil": v.outside_vigil,
           "compliance": v.compliance}
    if with_text:
        out["config"] = v.masked
    return out


async def _latest(session) -> dict[str, BackupVersion]:
    sub = select(BackupVersion.device_id, func.max(BackupVersion.taken_at).label("m")).group_by(BackupVersion.device_id).subquery()
    rows = (await session.execute(select(BackupVersion).join(sub, (BackupVersion.device_id == sub.c.device_id) &
                                                             (BackupVersion.taken_at == sub.c.m)))).scalars()
    return {v.device_id: v for v in rows}


async def _settings(session) -> dict:
    row = await session.get(Setting, "backup")
    return {"interval_minutes": 60, "revert_timer_s": 120, **((row.value or {}) if row else {})}


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


# ------------------------------------------------------------------ vue d'ensemble et équipements
@router.get("/overview")
async def overview(_: Principal = Depends(require("bak:read")), svc: Services = Depends(services),
                   session: AsyncSession = Depends(db_session)) -> dict:
    devices = (await session.execute(select(Device))).scalars().all()
    latest = await _latest(session)
    since = now_utc().timestamp() - 86400
    changed = (await session.execute(select(func.count()).select_from(BackupVersion)
                                     .where(BackupVersion.outside_vigil.is_(True)))).scalar_one()
    errors = 0
    for d in devices:
        if (await svc.redis.hget(f"bk:{d.id}", "error")) or not d.ssh_hostkey_fp:
            errors += 1
    noncompliant = sum(1 for v in latest.values() if (v.compliance or {}).get("failed"))
    return {"devices": len(devices), "backed_up": len(latest), "never": len(devices) - len(latest), "errors": errors,
            "non_compliant": noncompliant, "changed_outside_vigil": changed,
            "last_24h": sum(1 for v in latest.values() if v.taken_at.timestamp() >= since),
            "settings": await _settings(session)}


@router.get("/devices")
async def devices(_: Principal = Depends(require("bak:read")), svc: Services = Depends(services),
                  session: AsyncSession = Depends(db_session)) -> list[dict]:
    latest = await _latest(session)
    counts = dict((await session.execute(select(BackupVersion.device_id, func.count()).group_by(BackupVersion.device_id))).all())
    out = []
    for d in (await session.execute(select(Device).order_by(Device.name))).scalars():
        v = latest.get(d.id)
        state = await svc.redis.hgetall(f"bk:{d.id}")
        out.append({"id": d.id, "name": d.name, "ip": d.ip, "site": d.site, "state": d.state,
                    "fingerprint_confirmed": bool(d.ssh_hostkey_fp), "versions": counts.get(d.id, 0),
                    "last": v_out(v) if v else None, "last_try": state.get("last_try"),
                    "error": state.get("error") or ("Empreinte SSH à confirmer." if not d.ssh_hostkey_fp else None)})
    return out


@router.get("/devices/{device_id}/versions")
async def versions(device_id: str, _: Principal = Depends(require("bak:read")),
                   session: AsyncSession = Depends(db_session)) -> list[dict]:
    if await session.get(Device, device_id) is None:
        _404("Équipement")
    rows = (await session.execute(select(BackupVersion).where(BackupVersion.device_id == device_id)
                                  .order_by(BackupVersion.taken_at.desc()).limit(200))).scalars()
    return [v_out(v) for v in rows]


@router.get("/versions/{version_id}")
async def version(version_id: str, _: Principal = Depends(require("bak:read")),
                  session: AsyncSession = Depends(db_session)) -> dict:
    v = await session.get(BackupVersion, version_id)
    if v is None:
        _404("Version")
    return v_out(v, with_text=True)


@router.get("/diff")
async def compare(a: str, b: str, _: Principal = Depends(require("bak:read")), session: AsyncSession = Depends(db_session)) -> dict:
    va, vb = await session.get(BackupVersion, a[:36]), await session.get(BackupVersion, b[:36])
    if va is None or vb is None:
        _404("Version")
    names = {d.id: d.name for d in (await session.execute(select(Device).where(Device.id.in_([va.device_id, vb.device_id])))).scalars()}
    return {"a": v_out(va), "b": v_out(vb),
            **texte.diff(va.masked, vb.masked, f"{names.get(va.device_id)} {va.taken_at:%d/%m %H:%M}",
                         f"{names.get(vb.device_id)} {vb.taken_at:%d/%m %H:%M}")}


@router.get("/versions/{version_id}/download")
async def download(version_id: str, request: Request, p: Principal = Depends(require("bak:download")),
                   svc: Services = Depends(services), session: AsyncSession = Depends(db_session)):
    """Télécharger une configuration : version MASQUÉE uniquement, code + visage, inscrit au journal."""
    v = await session.get(BackupVersion, version_id)
    if v is None:
        _404("Version")
    await consume_stepup(request, p, "bak:download", f"version:{version_id}")
    dev = await session.get(Device, v.device_id)
    await _audit(svc, session, request, p, "backup.download", {"version": version_id, "device": v.device_id})
    await session.commit()
    name = SAFE_NAME.sub("-", f"{dev.name if dev else 'equipement'}-{v.taken_at:%Y%m%d-%H%M}")
    return PlainTextResponse(v.masked, headers={"Content-Disposition": f'attachment; filename="{name}.txt"',
                                                "Cache-Control": "no-store"})


@router.post("/run", status_code=status.HTTP_202_ACCEPTED)
async def run(body: BackupRunIn, request: Request, p: Principal = Depends(require("bak:run")),
              svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Sauvegarder maintenant (tous les équipements si la liste est vide)."""
    if body.device_ids:
        found = set((await session.execute(select(Device.id).where(Device.id.in_(body.device_ids)))).scalars())
        if len(found) != len(set(body.device_ids)):
            _404("Équipement")
    await _audit(svc, session, request, p, "backup.run", {"devices": body.device_ids or "tous"})
    await session.commit()
    job = await jobs.submit(svc.redis, "backup", {"device_ids": body.device_ids, "trigger": "manuelle", "by": p.email})
    return {"job": job}


@router.get("/jobs/{job_id}")
async def job_status(job_id: str, _: Principal = Depends(require("bak:read")), svc: Services = Depends(services)) -> dict:
    import json
    raw = await svc.redis.get(f"reseau:job:{job_id[:36]}")
    return {"done": bool(raw), "result": json.loads(raw) if raw else None}


# ------------------------------------------------------------------ conformité
@router.get("/compliance")
async def compliance(_: Principal = Depends(require("bak:read")), session: AsyncSession = Depends(db_session)) -> dict:
    latest = await _latest(session)
    names = {d.id: d.name for d in (await session.execute(select(Device))).scalars()}
    per_rule: dict[str, list] = {}
    for dev_id, v in latest.items():
        for f in (v.compliance or {}).get("failed", []):
            per_rule.setdefault(f["id"], []).append(names.get(dev_id, dev_id))
    rules = (await session.execute(select(ComplianceRule).order_by(ComplianceRule.builtin.desc(), ComplianceRule.id))).scalars()
    return {"devices": [{"device_id": k, "name": names.get(k, k), "failed": (v.compliance or {}).get("failed", []),
                         "passed": (v.compliance or {}).get("passed"), "total": (v.compliance or {}).get("total"),
                         "version": v.id} for k, v in sorted(latest.items(), key=lambda kv: names.get(kv[0], ""))],
            "rules": [{"id": r.id, "name": r.name, "kind": r.kind, "pattern": r.pattern, "severity": r.severity,
                       "advice": r.advice, "enabled": r.enabled, "builtin": r.builtin,
                       "failing": sorted(per_rule.get(r.id, []))} for r in rules]}


@router.post("/rules", status_code=status.HTTP_201_CREATED)
async def add_rule(body: RuleIn, request: Request, p: Principal = Depends(require("bak:approve")),
                   svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    try:
        texte.check_pattern(body.pattern)
    except texte.RuleRefused as e:
        raise HTTPException(UNPROC, str(e))
    rid = "perso-" + SAFE_NAME.sub("-", body.name.lower())[:30].strip("-")
    if await session.get(ComplianceRule, rid):
        raise HTTPException(status.HTTP_409_CONFLICT, "Une règle porte déjà ce nom.")
    session.add(ComplianceRule(id=rid, name=body.name, kind=body.kind, pattern=body.pattern, severity=body.severity,
                               advice=body.advice))
    await _audit(svc, session, request, p, "rule.create", {"rule": rid, "pattern": body.pattern})
    await session.commit()
    return {"id": rid}


@router.patch("/rules/{rule_id}")
async def toggle_rule(rule_id: str, body: RulePatchIn, request: Request, p: Principal = Depends(require("bak:approve")),
                      svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    r = await session.get(ComplianceRule, rule_id[:40])
    if r is None:
        _404("Règle")
    r.enabled = body.enabled
    await _audit(svc, session, request, p, "rule.toggle", {"rule": rule_id, "enabled": body.enabled})
    await session.commit()
    return {"id": r.id, "enabled": r.enabled}


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: str, request: Request, p: Principal = Depends(require("bak:approve")),
                      svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> None:
    r = await session.get(ComplianceRule, rule_id[:40])
    if r is None:
        _404("Règle")
    if r.builtin:
        raise HTTPException(status.HTTP_409_CONFLICT, "Une règle intégrée se désactive, elle ne se supprime pas.")
    await session.delete(r)
    await _audit(svc, session, request, p, "rule.delete", {"rule": rule_id})
    await session.commit()


@router.get("/settings")
async def get_settings_(_: Principal = Depends(require("bak:read")), session: AsyncSession = Depends(db_session)) -> dict:
    return await _settings(session)


@router.put("/settings")
async def put_settings(body: BackupSettingsIn, request: Request, p: Principal = Depends(require("bak:approve")),
                       svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    row = await session.get(Setting, "backup")
    value = body.model_dump()
    if row:
        row.value = value
    else:
        session.add(Setting(key="backup", value=value))
    await _audit(svc, session, request, p, "backup.settings", value)
    await session.commit()
    return value


# ------------------------------------------------------------------ restauration
def r_out(r: Restore) -> dict:
    return {"id": r.id, "device_id": r.device_id, "version_id": r.version_id, "requested_by": r.requested_by,
            "status": r.status, "revert_timer_s": r.revert_timer_s, "log": r.log, "created_at": r.created_at.isoformat(),
            "finished_at": r.finished_at.isoformat() if r.finished_at else None}


@router.post("/restores", status_code=status.HTTP_202_ACCEPTED)
async def restore(body: RestoreIn, request: Request, p: Principal = Depends(require(RESTORE)),
                  svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Remettre une version : compte de modification, minuteur de retour arrière, code + visage."""
    d = await session.get(Device, body.device_id)
    v = await session.get(BackupVersion, body.version_id)
    if d is None or v is None or v.device_id != d.id:
        raise HTTPException(UNPROC, "Cette version n'appartient pas à cet équipement.")
    prof = await session.get(AccessProfile, d.profile_id)
    if prof is None or not prof.ssh_write_key_secret:
        raise HTTPException(status.HTTP_409_CONFLICT, "Le profil de cet équipement n'a pas de compte de modification.")
    if (await session.execute(select(Restore.id).where(Restore.device_id == d.id,
                                                       Restore.status.in_(("queued", "applying", "verifying"))))).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Une restauration est déjà en cours sur cet équipement.")
    await consume_stepup(request, p, RESTORE, f"restore:{d.id}:{v.id}")
    conf = await _settings(session)
    r = Restore(device_id=d.id, version_id=v.id, requested_by=p.email, revert_timer_s=conf["revert_timer_s"])
    session.add(r)
    await session.flush()
    await _audit(svc, session, request, p, "backup.restore", {"restore": r.id, "device": d.name, "version": v.id,
                                                              "taken_at": v.taken_at.isoformat()})
    await session.commit()
    await jobs.submit(svc.redis, "restore", {"restore_id": r.id, "by": p.email})
    return r_out(r)


@router.get("/restores/{restore_id}")
async def get_restore(restore_id: str, _: Principal = Depends(require("bak:read")),
                      session: AsyncSession = Depends(db_session)) -> dict:
    r = await session.get(Restore, restore_id[:36])
    if r is None:
        _404("Restauration")
    return r_out(r)


# ------------------------------------------------------------------ déploiement de masse
def d_out(d: Deployment) -> dict:
    return {"id": d.id, "name": d.name, "lines": d.lines, "device_ids": d.device_ids, "status": d.status,
            "created_by": d.created_by_email, "approved_by": d.approved_by or None, "preview": d.preview,
            "results": d.results, "revert_timer_s": d.revert_timer_s, "created_at": d.created_at.isoformat(),
            "finished_at": d.finished_at.isoformat() if d.finished_at else None}


@router.post("/deployments", status_code=status.HTTP_201_CREATED)
async def create_deployment(body: DeploymentIn, request: Request, p: Principal = Depends(require("bak:run")),
                            svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Préparer un déploiement : lignes contrôlées, aperçu calculé (une PRÉVISION), en attente d'un second admin."""
    try:
        lines = texte.check_lines(body.lines)
    except texte.RuleRefused as e:
        await _audit(svc, session, request, p, "deploy.refused", {"name": body.name, "reason": str(e)}, outcome="refused")
        await session.commit()
        raise HTTPException(UNPROC, str(e))
    ids = list(dict.fromkeys(body.device_ids))
    devs = {d.id: d for d in (await session.execute(select(Device).where(Device.id.in_(ids)))).scalars()}
    if len(devs) != len(ids):
        _404("Équipement")
    missing = [d.name for d in devs.values() if not d.ssh_hostkey_fp]
    if missing:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Empreinte SSH à confirmer d'abord : {', '.join(missing)}.")
    latest = await _latest(session)
    rules = [{"id": r.id, "name": r.name, "kind": r.kind, "pattern": r.pattern, "severity": r.severity, "advice": r.advice}
             for r in (await session.execute(select(ComplianceRule).where(ComplianceRule.enabled.is_(True)))).scalars()]
    preview = {}
    for i in ids:
        v = latest.get(i)
        if v is None:
            preview[i] = {"name": devs[i].name, "error": "Jamais sauvegardé : sauvegardez-le avant de déployer."}
            continue
        after = texte.predict(v.masked, lines)
        before_failed = {f["id"] for f in (v.compliance or {}).get("failed", [])}
        after_failed = {f["id"] for f in texte.evaluate(after, rules)["failed"]}
        preview[i] = {"name": devs[i].name, "based_on": v.id, **texte.diff(v.masked, after),
                      "fixes": sorted(before_failed - after_failed), "breaks": sorted(after_failed - before_failed)}
    if any("error" in x for x in preview.values()):
        raise HTTPException(status.HTTP_409_CONFLICT, "; ".join(f"{x['name']} : {x['error']}" for x in preview.values() if "error" in x))
    conf = await _settings(session)
    d = Deployment(name=body.name, lines=lines, device_ids=ids, created_by=p.user_id, created_by_email=p.email,
                   preview=preview, revert_timer_s=conf["revert_timer_s"])
    session.add(d)
    await session.flush()
    await _audit(svc, session, request, p, "deploy.create", {"deployment": d.id, "devices": len(ids), "lines": lines})
    await session.commit()
    return d_out(d)


@router.get("/deployments")
async def list_deployments(_: Principal = Depends(require("bak:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(Deployment).order_by(Deployment.created_at.desc()).limit(50))).scalars()
    return [{k: v for k, v in d_out(d).items() if k not in ("preview", "results")} for d in rows]


@router.get("/deployments/{dep_id}")
async def get_deployment(dep_id: str, _: Principal = Depends(require("bak:read")),
                         session: AsyncSession = Depends(db_session)) -> dict:
    d = await session.get(Deployment, dep_id[:36])
    if d is None:
        _404("Déploiement")
    return d_out(d)


@router.post("/deployments/{dep_id}/approve", status_code=status.HTTP_202_ACCEPTED)
async def approve(dep_id: str, request: Request, p: Principal = Depends(require("bak:approve")),
                  svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Second administrateur : approuve ET lance (équipement test, puis lots de 5). Code + visage."""
    d = await session.get(Deployment, dep_id[:36])
    if d is None:
        _404("Déploiement")
    if d.status != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, "Ce déploiement n'attend pas d'approbation.")
    if d.created_by == p.user_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Quatre yeux : un autre administrateur doit approuver.")
    if RESTORE not in p.permissions:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Droit de modification des équipements requis.")
    await consume_stepup(request, p, RESTORE, f"deploy:{d.id}")
    d.status, d.approved_by = "running", p.email
    await _audit(svc, session, request, p, "deploy.approve", {"deployment": d.id, "requested_by": d.created_by_email})
    await session.commit()
    await jobs.submit(svc.redis, "deploy", {"deployment_id": d.id})
    return d_out(d)


@router.post("/deployments/{dep_id}/reject")
async def reject(dep_id: str, request: Request, p: Principal = Depends(require("bak:approve")),
                 svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    d = await session.get(Deployment, dep_id[:36])
    if d is None:
        _404("Déploiement")
    if d.status != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, "Ce déploiement n'attend pas d'approbation.")
    d.status, d.approved_by, d.finished_at = "rejected", p.email, now_utc()
    await _audit(svc, session, request, p, "deploy.reject", {"deployment": d.id})
    await session.commit()
    return d_out(d)


@router.post("/deployments/{dep_id}/cancel", status_code=status.HTTP_202_ACCEPTED)
async def cancel(dep_id: str, request: Request, p: Principal = Depends(require("bak:run")),
                 svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Arrêter avant le lot suivant (un lot commencé va jusqu'à sa vérification)."""
    d = await session.get(Deployment, dep_id[:36])
    if d is None:
        _404("Déploiement")
    if d.status == "pending":
        d.status, d.finished_at = "cancelled", now_utc()
    elif d.status == "running":
        await svc.redis.set(f"deploy:{d.id}:cancel", "1", ex=3600)
    await _audit(svc, session, request, p, "deploy.cancel", {"deployment": d.id})
    await session.commit()
    return {"id": d.id, "status": d.status}
