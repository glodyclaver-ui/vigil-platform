"""Compléments de l'inventaire et de la supervision :
import CSV, balayage de sous-réseau, validation des lots, détections de la sonde, serveurs DHCP
autorisés, instantanés et comparaison de cartes, modification d'un équipement.
"""
import ipaddress
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import csvimport, jobs
from ..authz import Principal, consume_stepup, require
from ..deps import Services, allowed_ranges, db_session, services
from ..audit import verify_chain
from ..models import AccessProfile, AuditLog, Detection, Device, Discovery, ImportBatch, KnownMac, Setting, now_utc
from ..schemas import BatchConfirmIn, CsvImportIn, DevicePatchIn, DhcpServersIn, FingerprintIn, SweepIn
from .inventory import CONFIG, _audit, device_out

router = APIRouter(prefix="/reseau", tags=["complements"])
UNPROC = status.HTTP_422_UNPROCESSABLE_CONTENT


def _need_face(p: Principal, what: str) -> None:
    if "webauthn" not in p.amr:
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Reconnaissance faciale requise pour {what}.",
                            headers={"X-Passkey-Required": "1"})


async def _profile(session, profile_id: str) -> AccessProfile:
    prof = await session.get(AccessProfile, profile_id)
    if prof is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Profil d'accès introuvable.")
    return prof


async def _one_running(session, source: str) -> None:
    if (await session.execute(select(ImportBatch.id).where(ImportBatch.source == source,
                                                           ImportBatch.status == "testing"))).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Un lot du même type est déjà en cours.")


def batch_out(b: ImportBatch, progress: dict | None = None) -> dict:
    counts: dict[str, int] = {}
    for r in b.rows or []:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"id": b.id, "source": b.source, "status": b.status, "params": b.params, "profile_id": b.profile_id,
            "created_at": b.created_at.isoformat(), "finished_at": b.finished_at.isoformat() if b.finished_at else None,
            "counts": counts, "progress": progress or {}, "rows": b.rows or []}


# ------------------------------------------------------------------ import CSV
@router.post("/imports/csv", status_code=status.HTTP_202_ACCEPTED)
async def import_csv(body: CsvImportIn, request: Request, p: Principal = Depends(require(CONFIG)),
                     svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    await _profile(session, body.profile_id)
    await _one_running(session, "csv")
    devices = (await session.execute(select(Device))).scalars().all()
    try:
        rows = csvimport.parse(body.csv, await allowed_ranges(session), {d.ip for d in devices}, {d.name for d in devices})
    except csvimport.CsvRefused as e:
        await _audit(svc, session, request, p, "import.csv", {"error": str(e)}, outcome="refused")
        await session.commit()
        raise HTTPException(UNPROC, str(e))
    b = ImportBatch(source="csv", profile_id=body.profile_id, rows=rows, created_by=p.user_id,
                    params={"lines": len(rows)})
    session.add(b)
    await session.flush()
    await _audit(svc, session, request, p, "import.csv", {"batch": b.id, "lines": len(rows)})
    await session.commit()
    await jobs.submit(svc.redis, "batch_test", {"batch_id": b.id})
    return batch_out(b)


# ------------------------------------------------------------------ balayage d'une plage
@router.post("/sweeps", status_code=status.HTTP_202_ACCEPTED)
async def sweep(body: SweepIn, request: Request, p: Principal = Depends(require(CONFIG)),
                svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    _need_face(p, "balayer une plage")
    try:
        net = ipaddress.ip_network(body.cidr, strict=False)
    except ValueError:
        raise HTTPException(UNPROC, "Plage invalide (ex. 10.99.0.0/24).")
    if net.version != 4 or net.prefixlen < svc.settings.sweep_min_prefix:
        raise HTTPException(UNPROC, f"Plage IPv4 de /{svc.settings.sweep_min_prefix} au plus (1024 adresses).")
    allowed = await allowed_ranges(session)
    if not any(net.subnet_of(a) for a in allowed if a.version == 4):
        raise HTTPException(UNPROC, "La plage doit être entièrement comprise dans une plage autorisée.")
    await _profile(session, body.profile_id)
    await _one_running(session, "sweep")
    b = ImportBatch(source="sweep", profile_id=body.profile_id, created_by=p.user_id, params={"cidr": str(net)})
    session.add(b)
    await session.flush()
    await _audit(svc, session, request, p, "sweep.start", {"batch": b.id, "cidr": str(net)})
    await session.commit()
    await jobs.submit(svc.redis, "sweep", {"batch_id": b.id})
    return batch_out(b)


@router.get("/batches")
async def list_batches(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(ImportBatch).order_by(ImportBatch.created_at.desc()).limit(20))).scalars()
    return [{k: v for k, v in batch_out(b).items() if k != "rows"} for b in rows]


@router.get("/batches/{batch_id}")
async def get_batch(batch_id: str, _: Principal = Depends(require("net:read")), svc: Services = Depends(services),
                    session: AsyncSession = Depends(db_session)) -> dict:
    b = await session.get(ImportBatch, batch_id)
    if b is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Lot introuvable.")
    return batch_out(b, await svc.redis.hgetall(f"reseau:batch:{batch_id}"))


@router.post("/batches/{batch_id}/confirm", status_code=status.HTTP_201_CREATED)
async def confirm_batch(batch_id: str, body: BatchConfirmIn, request: Request, p: Principal = Depends(require(CONFIG)),
                        svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    b = await session.get(ImportBatch, batch_id)
    if b is None or b.status != "ready":
        raise HTTPException(status.HTTP_409_CONFLICT, "Lot introuvable, pas terminé ou déjà importé.")
    by_ip = {r["ip"]: r for r in b.rows}
    for item in body.items:
        r = by_ip.get(item.ip)
        if r is None or r["status"] != "ok":
            raise HTTPException(UNPROC, f"{item.ip} : seuls les équipements testés avec succès s'importent.")
        if item.fingerprint != r.get("fingerprint"):
            raise HTTPException(status.HTTP_409_CONFLICT, f"{item.ip} : empreinte non confirmée ou différente.")
    allowed = await allowed_ranges(session)
    for item in body.items:                             # plages relues : elles ont pu changer depuis le test
        if not any(ipaddress.ip_address(item.ip) in a for a in allowed):
            raise HTTPException(UNPROC, f"{item.ip} : hors des plages autorisées.")
    await consume_stepup(request, p, CONFIG, f"batch:{batch_id}")
    created = []
    taken = {d.name for d in (await session.execute(select(Device))).scalars()}
    for item in body.items:
        r = by_ip[item.ip]
        if (await session.execute(select(Device.id).where(Device.ip == item.ip))).first():
            continue
        name = item.name or r.get("name") or f"equipement-{item.ip.replace('.', '-')}"
        if name in taken:
            name = f"{name[:50]}-{item.ip.split('.')[-1]}"
        taken.add(name)
        session.add(Device(name=name, ip=item.ip, kind=r.get("kind", "switch"), site=body.site or r.get("site", ""),
                           criticality=r.get("criticality", "normale"), profile_id=b.profile_id,
                           ssh_hostkey_fp=r["fingerprint"], sys_descr=(r.get("sys_descr") or "")[:160],
                           chassis_id=(r.get("chassis") or "")[:64], created_by=p.user_id))
        r["status"] = "imported"
        created.append({"name": name, "ip": item.ip})
    b.rows = [dict(r) for r in b.rows]
    b.status = "imported"
    await _audit(svc, session, request, p, f"{b.source}.import", {"batch": batch_id, "devices": created})
    await session.commit()
    await jobs.submit(svc.redis, "topology", {})
    return {"created": created}


# ------------------------------------------------------------------ détections (sonde passive)
def det_out(d: Detection) -> dict:
    return {"id": d.id, "kind": d.kind, "severity": d.severity, "mac": d.mac, "ip": d.ip, "summary": d.summary,
            "advice": d.advice, "details": d.details, "switch": d.switch, "port": d.port, "status": d.status,
            "count": d.count, "first_seen": d.first_seen.isoformat(), "last_seen": d.last_seen.isoformat(),
            "handled_by": d.handled_by or None}


@router.get("/detections")
async def detections(state: str = Query(default="open", pattern="^(open|acked|known|all)$"),
                     _: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    q = select(Detection).order_by(Detection.last_seen.desc()).limit(200)
    if state != "all":
        q = q.where(Detection.status == state)
    return [det_out(d) for d in (await session.execute(q)).scalars()]


@router.post("/detections/{det_id}/ack")
async def ack_detection(det_id: int, request: Request, p: Principal = Depends(require("net:alerts:ack")),
                        svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    d = await session.get(Detection, det_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Détection introuvable.")
    if d.status == "open":
        d.status, d.handled_by = "acked", p.email
        await _audit(svc, session, request, p, "detection.ack", {"detection": det_id, "mac": d.mac})
        await session.commit()
    return det_out(d)


@router.post("/detections/{det_id}/known")
async def mark_known(det_id: int, request: Request, p: Principal = Depends(require(CONFIG)),
                     svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """« Cet appareil est attendu » : il ne déclenchera plus d'alerte. Réservé aux nouveaux appareils, avec code + visage."""
    d = await session.get(Detection, det_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Détection introuvable.")
    if d.kind != "new_device":
        raise HTTPException(status.HTTP_409_CONFLICT, "Une usurpation ou un DHCP pirate ne peut pas être « connu ».")
    await consume_stepup(request, p, CONFIG, f"detection:{det_id}")
    if await session.get(KnownMac, d.mac) is None:
        session.add(KnownMac(mac=d.mac, ip=d.ip, label=f"marqué connu (détection {det_id})", approved_by=p.email))
    d.status, d.handled_by = "known", p.email
    await _audit(svc, session, request, p, "detection.known", {"detection": det_id, "mac": d.mac, "ip": d.ip})
    await session.commit()
    return det_out(d)


@router.get("/settings/dhcp")
async def get_dhcp(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> dict:
    row = await session.get(Setting, "dhcp_servers")
    return {"servers": (row.value or {}).get("servers", []) if row else []}


@router.put("/settings/dhcp")
async def put_dhcp(body: DhcpServersIn, request: Request, p: Principal = Depends(require(CONFIG)),
                   svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    await consume_stepup(request, p, CONFIG, "dhcp")
    row = await session.get(Setting, "dhcp_servers")
    if row:
        row.value = {"servers": body.servers}
    else:
        session.add(Setting(key="dhcp_servers", value={"servers": body.servers}))
    await _audit(svc, session, request, p, "dhcp.update", {"servers": body.servers})
    await session.commit()
    return {"servers": body.servers}


# ------------------------------------------------------------------ modifier un équipement
@router.patch("/devices/{device_id}")
async def patch_device(device_id: str, body: DevicePatchIn, request: Request, p: Principal = Depends(require(CONFIG)),
                       svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Nom, site, type, criticité. L'adresse, le profil et l'empreinte ne se modifient pas : supprimer puis ré-ajouter."""
    d = await session.get(Device, device_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Équipement introuvable.")
    changes = body.model_dump(exclude_none=True)
    if "name" in changes and changes["name"] != d.name and \
            (await session.execute(select(Device.id).where(Device.name == changes["name"]))).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Ce nom est déjà pris.")
    before = {k: getattr(d, k) for k in changes}
    for k, v in changes.items():
        setattr(d, k, v)
    await _audit(svc, session, request, p, "device.update", {"device": device_id, "before": before, "after": changes})
    await session.commit()
    return device_out(d)


@router.post("/devices/{device_id}/fingerprint")
async def confirm_fingerprint(device_id: str, body: FingerprintIn, request: Request, p: Principal = Depends(require(CONFIG)),
                              svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Confirmer (ou remplacer, après un changement de matériel) l'empreinte SSH d'un équipement inscrit :
    test de connexion réussi il y a moins de 10 minutes, même empreinte, code + visage."""
    d = await session.get(Device, device_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Équipement introuvable.")
    raw = await svc.redis.get(f"reseau:test:{d.ip}")
    test = json.loads(raw) if raw else None
    if not test or not test.get("ok") or test.get("fingerprint") != body.fingerprint:
        raise HTTPException(status.HTTP_409_CONFLICT, "Testez d'abord la connexion : l'empreinte doit être celle relevée par le test.")
    await consume_stepup(request, p, CONFIG, f"fingerprint:{device_id}")
    before = d.ssh_hostkey_fp
    d.ssh_hostkey_fp = body.fingerprint
    await _audit(svc, session, request, p, "device.fingerprint", {"device": device_id, "before": before, "after": body.fingerprint})
    await session.commit()
    return device_out(d)


@router.post("/profiles/{profile_id}/write-key", status_code=status.HTTP_201_CREATED)
async def write_key(profile_id: str, request: Request, p: Principal = Depends(require(CONFIG)),
                    svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    """Crée la clé du compte de MODIFICATION (restauration, déploiement). Seule la clé publique est montrée."""
    prof = await _profile(session, profile_id)
    await consume_stepup(request, p, CONFIG, f"profile-write:{profile_id}")
    await _audit(svc, session, request, p, "profile.write_key", {"profile": profile_id, "replaced": bool(prof.ssh_write_key_secret)})
    await session.commit()
    res = await jobs.wait(svc.redis, await jobs.submit(svc.redis, "genkey", {"profile_id": profile_id, "write": True}))
    if not res.get("ok"):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Collecteur indisponible.")
    return {"ssh_write_user": prof.ssh_write_user, "ssh_write_public_key": res["public_key"]}


# ------------------------------------------------------------------ journal du module (lecture, vérification)
@router.get("/audit")
async def audit_log(limit: int = Query(default=200, ge=1, le=500), _: Principal = Depends(require("audit:read")),
                    session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))).scalars()
    return [{"id": e.id, "ts": e.ts.isoformat(), "module": "réseau · sauvegardes", "action": e.action, "outcome": e.outcome,
             "actor": e.actor_label, "ip": e.ip, "user_agent": e.user_agent, "details": json.loads(e.details or "{}")} for e in rows]


@router.get("/audit/verify")
async def audit_verify(_: Principal = Depends(require("audit:read")), svc: Services = Depends(services),
                       session: AsyncSession = Depends(db_session)) -> dict:
    r = await verify_chain(session, svc.settings.audit_hmac_key)
    return {"intact": r.ok, "checked": r.checked, "broken_at": r.broken_at, "reason": r.reason}


# ------------------------------------------------------------------ cartes : instantanés et comparaison
@router.get("/topology/snapshots")
async def snapshots(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(Discovery).where(Discovery.status == "done")
                                  .order_by(Discovery.finished_at.desc()).limit(100))).scalars()
    return [{"id": d.id, "at": d.finished_at.isoformat() if d.finished_at else None,
             "kind": "planifié" if d.requested_by == "planifié" else "découverte",
             "nodes": len((d.result or {}).get("nodes", [])), "links": len((d.result or {}).get("links", []))} for d in rows]


def _graph(d: Discovery):
    """Identité d'un nœud : l'équipement inscrit s'il l'est, sinon son châssis (stable d'une carte à l'autre)."""
    res = d.result or {}
    nodes, ident = {}, {}
    for n in res.get("nodes", []):
        if n["status"] not in ("seed", "known", "new", "addr_missing", "out_of_range"):
            continue
        ch = n["chassis"]
        key = ch if not ch.startswith(("cdp:", "ip:")) else (n.get("device_id") or ch)
        ident[n["chassis"]] = key
        nodes[key] = {**n, "chassis": key}
    links = {}
    for link in res.get("links", []):
        a, b = ident.get(link["from"]), ident.get(link["to"])
        if a and b and a != b:
            links.setdefault(tuple(sorted((a, b))), {a: link["local_port"], b: link["remote_port"]})
    return nodes, links


@router.get("/topology/diff")
async def diff(since: str = Query(max_length=36), until: str | None = Query(default=None, max_length=36),
               _: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> dict:
    """Ce qui a changé entre deux cartes : équipements apparus ou disparus, liens ajoutés, retirés ou déplacés."""
    a = await session.get(Discovery, since)
    if until:
        b = await session.get(Discovery, until)
    else:
        b = (await session.execute(select(Discovery).where(Discovery.status == "done")
                                   .order_by(Discovery.finished_at.desc()).limit(1))).scalar_one_or_none()
    if a is None or b is None or a.status != "done" or b.status != "done":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Carte introuvable.")
    na, la = _graph(a)
    nb, lb = _graph(b)
    label = lambda n: {"chassis": n["chassis"], "name": n["name"], "ip": n["ip"]}
    name = lambda k: (nb.get(k) or na.get(k) or {}).get("name", k)
    moved = []
    for key in set(la) & set(lb):
        if la[key] != lb[key]:
            moved.append({"between": [name(key[0]), name(key[1])],
                          "before": {name(k): v for k, v in la[key].items()}, "after": {name(k): v for k, v in lb[key].items()}})
    return {"from": {"id": a.id, "at": a.finished_at.isoformat()}, "to": {"id": b.id, "at": b.finished_at.isoformat()},
            "devices_added": [label(nb[k]) for k in sorted(set(nb) - set(na))],
            "devices_removed": [label(na[k]) for k in sorted(set(na) - set(nb))],
            "links_added": [{"between": [name(k[0]), name(k[1])], "ports": {name(c): p for c, p in lb[k].items()}}
                            for k in sorted(set(lb) - set(la))],
            "links_removed": [{"between": [name(k[0]), name(k[1])], "ports": {name(c): p for c, p in la[k].items()}}
                              for k in sorted(set(la) - set(lb))],
            "links_moved": moved}


@router.post("/topology/refresh", status_code=status.HTTP_202_ACCEPTED)
async def refresh(_: Principal = Depends(require(CONFIG)), svc: Services = Depends(services)) -> dict:
    """Relire maintenant la carte (sans contacter d'équipement inconnu)."""
    await jobs.submit(svc.redis, "topology", {})
    return {"status": "queued", "at": now_utc().isoformat()}
