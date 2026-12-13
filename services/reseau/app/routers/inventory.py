"""Inventaire : profils d'accès, plages autorisées, test de connexion, équipements."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import jobs
from ..authz import Principal, consume_stepup, require
from ..deps import Services, allowed_ranges, client_meta, db_session, services
from ..models import AccessProfile, Device, Setting
from ..netguard import AddressRefused, check_address, parse_ranges
from ..schemas import DeviceIn, ProfileIn, RangesIn, TestIn

router = APIRouter(prefix="/reseau", tags=["inventaire"])
CONFIG = "net:config"


def device_out(d: Device) -> dict:
    return {"id": d.id, "name": d.name, "ip": d.ip, "kind": d.kind, "site": d.site, "criticality": d.criticality,
            "profile_id": d.profile_id, "state": d.state, "latency_ms": d.latency_ms, "sys_descr": d.sys_descr,
            "ssh_fingerprint": d.ssh_hostkey_fp, "chassis": d.chassis_id,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None}


async def _audit(svc: Services, session, request, p: Principal, action: str, details: dict, outcome="success"):
    ip, ua = client_meta(request)
    await svc.audit.append(session, action=action, outcome=outcome, actor_id=p.user_id, actor_label=p.email,
                           ip=ip, user_agent=ua, details=details)


# ------------------------------------------------------------------ plages autorisées
@router.get("/settings/ranges")
async def get_ranges(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> dict:
    row = await session.get(Setting, "allowed_ranges")
    return {"ranges": (row.value or {}).get("ranges", []) if row else []}


@router.put("/settings/ranges")
async def put_ranges(body: RangesIn, request: Request, p: Principal = Depends(require(CONFIG)),
                     svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    try:
        nets = parse_ranges(body.ranges)
    except (AddressRefused, ValueError) as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))
    await consume_stepup(request, p, CONFIG, "ranges")
    ranges = [str(n) for n in nets]
    row = await session.get(Setting, "allowed_ranges")
    if row:
        row.value = {"ranges": ranges}
    else:
        session.add(Setting(key="allowed_ranges", value={"ranges": ranges}))
    await _audit(svc, session, request, p, "ranges.update", {"ranges": ranges})
    await session.commit()
    return {"ranges": ranges}


# ------------------------------------------------------------------ profils d'accès
@router.get("/profiles")
async def list_profiles(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    rows = (await session.execute(select(AccessProfile).order_by(AccessProfile.name))).scalars()
    # les secrets ne sortent JAMAIS : seule la clé publique SSH, à installer sur les équipements
    return [{"id": r.id, "name": r.name, "snmp_user": r.snmp_user, "snmp": f"SNMPv3 {r.snmp_auth_proto}/{r.snmp_priv_proto}",
             "ssh_user": r.ssh_user, "ssh_public_key": r.ssh_public_key,
             "ssh_write_user": r.ssh_write_user, "ssh_write_public_key": r.ssh_write_public_key} for r in rows]


@router.post("/profiles", status_code=status.HTTP_201_CREATED)
async def create_profile(body: ProfileIn, request: Request, p: Principal = Depends(require(CONFIG)),
                         svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    if (await session.execute(select(AccessProfile.id).where(AccessProfile.name == body.name))).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Un profil porte déjà ce nom.")
    await consume_stepup(request, p, CONFIG, f"profile:{body.name}")
    prof = AccessProfile(name=body.name, snmp_user=body.snmp_user, ssh_user=body.ssh_user, snmp_secret=b"", created_by=p.user_id)
    session.add(prof)
    await session.flush()
    # chiffré pour le collecteur : l'API elle-même ne pourra plus jamais relire ces phrases
    prof.snmp_secret = svc.vault.seal({"auth": body.snmp_auth, "priv": body.snmp_priv}, f"profile:{prof.id}:snmp")
    await _audit(svc, session, request, p, "profile.create", {"profile": prof.id, "name": body.name})
    await session.commit()
    job = await jobs.submit(svc.redis, "genkey", {"profile_id": prof.id})
    res = await jobs.wait(svc.redis, job, timeout=15)
    return {"id": prof.id, "name": prof.name, "ssh_public_key": res.get("public_key", "")}


# ------------------------------------------------------------------ test de connexion
@router.post("/devices/test")
async def test_device(body: TestIn, p: Principal = Depends(require(CONFIG)), svc: Services = Depends(services),
                      session: AsyncSession = Depends(db_session)) -> dict:
    try:
        check_address(body.ip, await allowed_ranges(session))
    except AddressRefused as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))
    if await session.get(AccessProfile, body.profile_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Profil introuvable.")
    job = await jobs.submit(svc.redis, "test", {"ip": body.ip, "profile_id": body.profile_id})
    return await jobs.wait(svc.redis, job, timeout=25)


# ------------------------------------------------------------------ équipements
@router.get("/devices")
async def list_devices(_: Principal = Depends(require("net:read")), session: AsyncSession = Depends(db_session)) -> list[dict]:
    return [device_out(d) for d in (await session.execute(select(Device).order_by(Device.name))).scalars()]


@router.get("/devices/{device_id}")
async def get_device(device_id: str, _: Principal = Depends(require("net:read")),
                     session: AsyncSession = Depends(db_session)) -> dict:
    d = await session.get(Device, device_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Équipement introuvable.")
    return device_out(d)


@router.post("/devices", status_code=status.HTTP_201_CREATED)
async def create_device(body: DeviceIn, request: Request, p: Principal = Depends(require(CONFIG)),
                        svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> dict:
    try:
        ip = check_address(body.ip, await allowed_ranges(session))
    except AddressRefused as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e))
    raw = await svc.redis.get(f"reseau:test:{ip}")
    test = json.loads(raw) if raw else None
    # Rien n'est enregistré sans test réussi, et l'empreinte confirmée doit être celle relevée au test.
    if not test or not test.get("ok"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Lance d'abord un test de connexion réussi (valable 10 minutes).")
    if test.get("fingerprint") != body.confirmed_fingerprint:
        raise HTTPException(status.HTTP_409_CONFLICT, "L'empreinte confirmée ne correspond pas à celle de l'équipement.")
    if (await session.execute(select(Device.id).where((Device.ip == ip) | (Device.name == body.name)))).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Cet équipement est déjà dans l'inventaire.")
    await consume_stepup(request, p, CONFIG, ip)
    snmp = test.get("snmp", {})
    d = Device(name=body.name, ip=ip, kind=body.kind, site=body.site, criticality=body.criticality,
               profile_id=body.profile_id, ssh_hostkey_fp=body.confirmed_fingerprint, chassis_id=snmp.get("chassis", ""),
               sys_descr=snmp.get("sys_descr", ""), created_by=p.user_id)
    session.add(d)
    await session.flush()
    await _audit(svc, session, request, p, "device.create", {"device": d.id, "ip": ip, "fingerprint": d.ssh_hostkey_fp})
    await session.commit()
    await svc.redis.delete(f"reseau:test:{ip}")
    await jobs.submit(svc.redis, "topology", {})        # la carte montre aussitôt le nouvel équipement
    return device_out(d)


@router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_device(device_id: str, request: Request, p: Principal = Depends(require(CONFIG)),
                        svc: Services = Depends(services), session: AsyncSession = Depends(db_session)) -> None:
    d = await session.get(Device, device_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Équipement introuvable.")
    await consume_stepup(request, p, CONFIG, device_id)
    await _audit(svc, session, request, p, "device.delete", {"device": d.id, "ip": d.ip, "name": d.name})
    await session.delete(d)
    await session.commit()
