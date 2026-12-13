import ipaddress
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from .audit import AuditService
from .authz import AuthClient
from .netguard import parse_ranges
from .vault import VaultWriter

TRUSTED_PROXIES = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


@dataclass
class Services:
    settings: object
    sessions: async_sessionmaker[AsyncSession]
    redis: object
    auth: AuthClient
    vault: VaultWriter
    audit: AuditService


def services(request: Request) -> Services:
    return request.app.state.services


async def db_session(request: Request):
    async with request.app.state.services.sessions() as s:
        yield s


def client_meta(request: Request) -> tuple[str, str]:
    peer = request.client.host if request.client else ""
    ip = peer
    try:
        trusted = any(ipaddress.ip_address(peer) in n for n in TRUSTED_PROXIES)
    except ValueError:
        trusted = False
    fwd = request.headers.get("x-forwarded-for")
    if trusted and fwd:
        try:
            ip = str(ipaddress.ip_address(fwd.split(",")[-1].strip()))
        except ValueError:
            ip = peer
    return ip, request.headers.get("user-agent", "")[:255]


async def allowed_ranges(session) -> list:
    from .models import Setting
    row = await session.get(Setting, "allowed_ranges")
    return parse_ranges((row.value or {}).get("ranges", []) if row else [])
