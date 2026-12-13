"""Anti-force brute.

Les échecs sont comptés sur TROIS axes à la fois : le compte visé, l'adresse IP et l'appareil.
Changer d'IP avec un VPN ne remet donc pas le compteur du compte à zéro.

- 3 échecs dans la fenêtre → blocage temporaire de l'axe concerné.
- Le délai augmente à chaque nouveau blocage : 1 min → 15 min → 1 h → 24 h.
- Jamais de blocage définitif automatique (sinon un attaquant pourrait verrouiller n'importe qui).
- Les adresses inconnues sont comptées exactement comme les vraies (pas d'énumération).
- Au-delà d'un seuil d'échecs tous comptes confondus, le « mode renforcé » s'active
  (attaque répartie sur beaucoup d'IP) : le seuil par axe tombe à 2.
"""
import hashlib
from dataclasses import dataclass

from redis.asyncio import Redis


def _h(value: str) -> str:
    return hashlib.sha256(value.lower().encode()).hexdigest()[:32]


@dataclass
class Scopes:
    account: str
    ip: str
    device: str

    def keys(self) -> list[str]:
        return [f"acct:{_h(self.account)}", f"ip:{self.ip}", f"dev:{_h(self.device)}"]


class BruteForceGuard:
    def __init__(self, redis: Redis, max_failures: int, window: int, steps: list[int], global_threshold: int):
        self.r, self.max_failures, self.window, self.steps = redis, max_failures, window, steps
        self.global_threshold = global_threshold

    async def reinforced(self) -> bool:
        count = await self.r.get("bf:global")
        return count is not None and int(count) >= self.global_threshold

    async def retry_after(self, scopes: Scopes) -> int:
        """Secondes avant de pouvoir réessayer (0 si aucun blocage)."""
        waits = [await self.r.ttl(f"bf:lock:{k}") for k in scopes.keys()]
        return max([w for w in waits if w and w > 0], default=0)

    async def register_failure(self, scopes: Scopes) -> int:
        """Enregistre un échec ; renvoie le blocage le plus long déclenché (secondes), 0 sinon."""
        g = await self.r.incr("bf:global")
        if g == 1:
            await self.r.expire("bf:global", 300)
        limit = self.max_failures - 1 if await self.reinforced() else self.max_failures
        longest = 0
        for k in scopes.keys():
            count = await self.r.incr(f"bf:fail:{k}")
            if count == 1:
                await self.r.expire(f"bf:fail:{k}", self.window)
            if count >= limit:
                level = await self.r.incr(f"bf:level:{k}")
                await self.r.expire(f"bf:level:{k}", 7 * 86400)
                duration = self.steps[min(level, len(self.steps)) - 1]
                await self.r.set(f"bf:lock:{k}", "1", ex=duration)
                await self.r.delete(f"bf:fail:{k}")
                longest = max(longest, duration)
        return longest

    async def register_success(self, scopes: Scopes) -> None:
        # Le compteur du compte et de l'appareil repart à zéro ; celui de l'IP reste (NAT partagé).
        for k in scopes.keys():
            if not k.startswith("ip:"):
                await self.r.delete(f"bf:fail:{k}", f"bf:level:{k}")
