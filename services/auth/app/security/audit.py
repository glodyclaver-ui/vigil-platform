"""Journal d'audit inaltérable.

Chaque entrée porte l'empreinte HMAC-SHA256 de son contenu ET de l'empreinte précédente.
Modifier, insérer ou supprimer une ligne casse la chaîne à partir de cet endroit, ce que
`verify_chain` détecte. En base, le rôle applicatif n'a pas le droit UPDATE/DELETE sur la
table et un déclencheur refuse toute modification (voir migrate.py).
"""
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import timezone

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditLog, now_utc

GENESIS = "0" * 64


def _payload(e: AuditLog) -> bytes:
    ts = e.ts if e.ts.tzinfo else e.ts.replace(tzinfo=timezone.utc)
    fields = [ts.isoformat(), e.module, e.action, e.outcome, e.actor_id or "", e.actor_label,
              e.ip, e.user_agent, e.details, e.prev_hash]
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()


def _sign(key: str, e: AuditLog) -> str:
    return hmac.new(key.encode(), _payload(e), hashlib.sha256).hexdigest()


class AuditService:
    def __init__(self, hmac_key: str):
        self.key = hmac_key

    async def append(self, session: AsyncSession, *, action: str, outcome: str, actor_id: str | None = None,
                     actor_label: str = "", ip: str = "", user_agent: str = "", details: dict | None = None,
                     module: str = "securite") -> AuditLog:
        bind = session.get_bind()
        if bind.dialect.name == "postgresql":
            # Sérialise les écritures du journal : deux entrées ne peuvent pas reprendre le même maillon.
            await session.execute(text("SELECT pg_advisory_xact_lock(424242)"))
        last = (await session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))).scalar_one_or_none()
        entry = AuditLog(ts=now_utc().replace(microsecond=0), module=module, action=action, outcome=outcome,
                         actor_id=actor_id, actor_label=actor_label[:320], ip=ip[:64], user_agent=user_agent[:255],
                         details=json.dumps(details or {}, ensure_ascii=False, sort_keys=True),
                         prev_hash=last.hash if last else GENESIS)
        entry.hash = _sign(self.key, entry)
        session.add(entry)
        await session.flush()
        return entry


@dataclass
class ChainReport:
    ok: bool
    checked: int
    broken_at: int | None = None
    reason: str = ""


async def verify_chain(session: AsyncSession, key: str) -> ChainReport:
    prev = GENESIS
    count = 0
    rows = await session.stream_scalars(select(AuditLog).order_by(AuditLog.id))
    async for e in rows:
        count += 1
        if e.prev_hash != prev:
            return ChainReport(False, count, e.id, "maillon manquant ou réordonné")
        if not hmac.compare_digest(e.hash, _sign(key, e)):
            return ChainReport(False, count, e.id, "contenu modifié")
        prev = e.hash
    return ChainReport(True, count)
