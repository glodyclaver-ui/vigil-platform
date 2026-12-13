"""Codes de vérification à 6 chiffres : 5 minutes, usage unique, 3 essais, empreinte HMAC.

Le code n'est jamais stocké en clair : seule son empreinte HMAC est gardée dans Redis.
"""
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from redis.asyncio import Redis


@dataclass
class OtpResult:
    ok: bool
    exhausted: bool = False      # 3 essais atteints : le défi est détruit
    expired: bool = False        # absent : expiré, déjà utilisé ou inconnu
    data: dict | None = None


class OtpService:
    def __init__(self, redis: Redis, hmac_key: str, ttl: int, max_attempts: int, sends_per_hour: int):
        self.redis, self.key, self.ttl = redis, hmac_key.encode(), ttl
        self.max_attempts, self.sends_per_hour = max_attempts, sends_per_hour

    def _digest(self, challenge_id: str, code: str) -> str:
        # Le défi fait partie du message : un code ne vaut que pour son défi.
        return hmac.new(self.key, f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()

    async def can_send(self, user_id: str) -> bool:
        key = f"otp:sent:{user_id}"
        count = await self.redis.incr(key)
        if count == 1:
            await self.redis.expire(key, 3600)
        return count <= self.sends_per_hour

    async def create(self, user_id: str, purpose: str, extra: dict | None = None) -> tuple[str, str]:
        challenge_id = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(1_000_000):06d}"
        payload = {"user_id": user_id, "purpose": purpose, "digest": self._digest(challenge_id, code),
                   "attempts": 0, **(extra or {})}
        await self.redis.set(f"otp:{challenge_id}", json.dumps(payload), ex=self.ttl)
        return challenge_id, code

    async def verify(self, challenge_id: str, code: str, purpose: str) -> OtpResult:
        key = f"otp:{challenge_id}"
        raw = await self.redis.get(key)
        if raw is None:
            return OtpResult(ok=False, expired=True)
        data = json.loads(raw)
        if data.get("purpose") != purpose:
            return OtpResult(ok=False, expired=True)
        code = (code or "").strip()
        good = len(code) == 6 and code.isdigit() and hmac.compare_digest(data["digest"], self._digest(challenge_id, code))
        if good:
            # usage unique : supprimé avant de répondre (GETDEL atomique pour éviter un double usage)
            if await self.redis.getdel(key) is None:
                return OtpResult(ok=False, expired=True)
            return OtpResult(ok=True, data=data)
        data["attempts"] += 1
        if data["attempts"] >= self.max_attempts:
            await self.redis.delete(key)
            return OtpResult(ok=False, exhausted=True, data=data)
        ttl = await self.redis.ttl(key)
        await self.redis.set(key, json.dumps(data), ex=max(ttl, 1))
        return OtpResult(ok=False, data=data)
