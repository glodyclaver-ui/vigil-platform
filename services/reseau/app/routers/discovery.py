"""Découverte par rebond (LLDP) : lancement, suivi, annulation, import des équipements cochés."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import jobs
from ..authz import Principal, consume_stepup, require
from ..deps import Services, allowed_ranges, client_meta, db_session, services
from ..models import Device, Discovery
from ..netguard import AddressRefused, check_address
from ..schemas import DiscoveryIn, ImportIn

router = APIRouter(prefix="/reseau/discoveries", tags=["decouverte"])
CONFIG = "net:config"


def out(d: Discovery, progress: dict | None = None) -> dict:
    return {"id": d.id, "seed_device_id": d.seed_device_id, "depth": d.depth, "status": d.status,
            "created_at": d.created_at.isoformat(), "finished_at": d.finished_at.isoformat() if d.finished_at else None,
            "progress": progress or {}, "result": d.result or {}, "imported": d.imported}


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def start(body: DiscoveryIn, request: Request, p: Principal = Depends(require(CONFIG)),
                svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    # Lancer une découverte, c'est utiliser des identifiants du coffre contre des machines :
    # la session doit avoir été ouverte avec la reconnaissance faciale.
    if "webauthn" not in p.amr:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Reconnaissance faciale requise pour lancer une découverte.",
                            headers={"X-Passkey-Required": "1"})
    seed = await session.get(Device, body.seed_device_id)
    if seed is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Équipement de départ introuvable.")
    running = (await session.execute(select(Discovery.id).where(Discovery.status.in_(("queued", "running"))))).first()
    if running:
        raise HTTPException(status.HTTP_409_CONFLICT, "Une découverte est déjà en cours.")
    d = Discovery(seed_device_id=seed.id, depth=min(body.depth, svc.settings.discovery_max_depth), requested_by=p.user_id)
    session.add(d)
    await session.flush()
    ip, ua = client_meta(request)
    await svc.audit.append(session, action="discovery.start", outcome="success", actor_id=p.user_id, actor_label=p.email,
                           ip=ip, user_agent=ua, details={"discovery": d.id, "seed": seed.ip, "depth": d.depth})
    await session.commit()
    await jobs.submit(svc.redis, "discover", {"discovery_id": d.id})
    return out(d)


@router.get("/{discovery_id}")
async def get(discovery_id: str, _: Principal = Depends(require("net:read")), svc: Services = Depends(services),
              session: AsyncSession = Depends(db_session)) -> dict:
    d = await session.get(Discovery, discovery_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Découverte introuvable.")
    return out(d, await svc.redis.hgetall(f"reseau:discovery:{discovery_id}"))


@router.delete("/{discovery_id}", status_code=status.HTTP_202_ACCEPTED)
async def cancel(discovery_id: str, _: Principal = Depends(require(CONFIG)), svc: Services = Depends(services)) -> dict:
    await svc.redis.set(f"reseau:discovery:{discovery_id}:cancel", "1", ex=3600)
    return {"id": discovery_id, "status": "cancelling"}


@router.post("/{discovery_id}/import", status_code=status.HTTP_201_CREATED)
async def import_nodes(discovery_id: str, body: ImportIn, request: Request, p: Principal = Depends(require(CONFIG)),
                       svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    d = await session.get(Discovery, discovery_id)
    if d is None or d.status != "done":
        raise HTTPException(status.HTTP_409_CONFLICT, "Découverte introuvable ou pas terminée.")
    nodes = {n["chassis"]: n for n in (d.result or {}).get("nodes", [])}
    allowed = await allowed_ranges(session)
    seed = await session.get(Device, d.seed_device_id)
    to_add = []
    for ch in body.chassis:
        n = nodes.get(ch)
        if n is None or n["status"] != "new":
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{ch} : seuls les nouveaux équipements joignables s'importent.")
        try:
            check_address(n["ip"], allowed)
        except AddressRefused as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{ch} : {e}")
        if not n.get("fingerprint") or body.fingerprints.get(ch) != n["fingerprint"]:
            raise HTTPException(status.HTTP_409_CONFLICT, f"{ch} : empreinte non confirmée ou différente.")
        to_add.append(n)
    # double validation liée à CETTE découverte (la liste exacte est inscrite au journal)
    await consume_stepup(request, p, CONFIG, f"discovery:{discovery_id}")
    created = []
    for n in to_add:
        if (await session.execute(select(Device.id).where(Device.ip == n["ip"]))).first():
            continue
        name = (n["name"] or f"equipement-{n['ip'].replace('.', '-')}")[:63]
        if (await session.execute(select(Device.id).where(Device.name == name))).first():
            name = f"{name[:50]}-{n['ip'].split('.')[-1]}"
        dev = Device(name=name, ip=n["ip"], kind="switch", site=body.site, profile_id=seed.profile_id,
                     ssh_hostkey_fp=n["fingerprint"], chassis_id=n["chassis"], sys_descr=n.get("descr", "")[:160],
                     created_by=p.user_id)
        session.add(dev)
        created.append({"name": name, "ip": n["ip"], "chassis": n["chassis"]})
    d.imported = True
    ip, ua = client_meta(request)
    await svc.audit.append(session, action="discovery.import", outcome="success", actor_id=p.user_id, actor_label=p.email,
                           ip=ip, user_agent=ua, details={"discovery": discovery_id, "devices": created})
    await session.commit()
    await jobs.submit(svc.redis, "topology", {})
    return {"created": created}


@router.get("", include_in_schema=False)
async def latest(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(Discovery).order_by(Discovery.created_at.desc()).limit(20))).scalars()
    return [{k: v for k, v in out(d).items() if k != "result"} for d in rows]


topology = APIRouter(prefix="/reseau", tags=["topologie"])


@topology.get("/topology")
async def get_topology(snapshot: str | None = None, _: Principal = Depends(require("net:read")),
                       session: AsyncSession = Depends(db_session)) -> dict:
    """Carte : équipements de l'inventaire (avec leur état) + liens de la dernière carte (ou d'une carte passée)."""
    devices = (await session.execute(select(Device))).scalars().all()
    if snapshot:
        last = await session.get(Discovery, snapshot[:36])
        if last is None or last.status != "done":
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Carte introuvable.")
    else:
        last = (await session.execute(select(Discovery).where(Discovery.status == "done")
                                      .order_by(Discovery.finished_at.desc()).limit(1))).scalar_one_or_none()
    nodes = {d.id: {"id": d.id, "name": d.name, "ip": d.ip, "state": d.state, "kind": d.kind, "inventory": True} for d in devices}
    by_chassis = {d.chassis_id: d.id for d in devices if d.chassis_id}
    by_ip = {d.ip: d.id for d in devices}
    links = []
    if last:
        res = last.result or {}
        ident = {}
        for n in res.get("nodes", []):
            dev = n.get("device_id") if n.get("device_id") in nodes else None
            dev = dev or by_chassis.get(n["chassis"]) or (by_ip.get(n["ip"]) if n.get("ip") else None)
            if dev:
                ident[n["chassis"]] = dev
                continue
            nid = f"lldp:{n['chassis']}"
            ident[n["chassis"]] = nid
            nodes[nid] = {"id": nid, "name": n["name"], "ip": n["ip"], "state": n["status"], "kind": "inconnu",
                          "inventory": False, "protocol": n.get("protocol", "lldp"), "suspicious": n.get("suspicious", False)}
        seen = set()
        for link in res.get("links", []):
            aid, bid = ident.get(link["from"]), ident.get(link["to"])
            if not aid or not bid or aid == bid:
                continue
            key = tuple(sorted((aid, bid)))
            if key in seen:
                continue
            seen.add(key)
            down = any(nodes[x].get("state") == "down" for x in (aid, bid))
            links.append({"a": aid, "a_port": link["local_port"], "b": bid, "b_port": link["remote_port"],
                          "state": "down" if down else "up"})
    return {"nodes": list(nodes.values()), "links": links, "discovery": last.id if last else None,
            "at": last.finished_at.isoformat() if last and last.finished_at else None}
