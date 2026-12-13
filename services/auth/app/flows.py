"""Parcours de connexion à plusieurs facteurs, gardé côté serveur (Redis, 5 minutes).

Un parcours sait quels facteurs sont déjà prouvés (`satisfied`) et lesquels restent exigés
(`required`). Le client ne peut pas sauter une étape : il ne connaît que l'identifiant du parcours.

    mot de passe → code (e-mail OU application)     (utilisateur)
    mot de passe → code de secours                  (récupération : session limitée, sans pouvoir d'administration)
    mot de passe → code e-mail → passkey (visage)   (admin, super-admin)
    passkey      → (code e-mail si admin)
"""
import json
import secrets
from dataclasses import asdict, dataclass, field

from redis.asyncio import Redis


@dataclass
class Flow:
    id: str
    purpose: str                       # "login" | "stepup"
    user_id: str | None
    satisfied: list[str] = field(default_factory=list)
    required: list[str] = field(default_factory=list)
    otp_challenge: str | None = None
    webauthn_challenge: str | None = None   # base64url
    action: str = ""
    target: str = ""
    method: str = ""                   # 2e facteur choisi : email | totp | recovery (« Essayer une autre méthode »)
    proofs: list[str] = field(default_factory=list)   # précisions ajoutées à l'amr (ex. "totp")

    @property
    def next(self) -> str:
        for f in self.required:
            if f not in self.satisfied:
                return f
        return "done"


class FlowStore:
    def __init__(self, redis: Redis, ttl: int):
        self.r, self.ttl = redis, ttl

    async def create(self, **kwargs) -> Flow:
        flow = Flow(id=secrets.token_urlsafe(24), **kwargs)
        await self.save(flow)
        return flow

    async def save(self, flow: Flow) -> None:
        ttl = await self.r.ttl(f"flow:{flow.id}")
        await self.r.set(f"flow:{flow.id}", json.dumps(asdict(flow)), ex=ttl if ttl and ttl > 0 else self.ttl)

    async def get(self, flow_id: str, purpose: str) -> Flow | None:
        raw = await self.r.get(f"flow:{flow_id}")
        if raw is None:
            return None
        flow = Flow(**json.loads(raw))
        return flow if flow.purpose == purpose else None

    async def delete(self, flow_id: str) -> None:
        await self.r.delete(f"flow:{flow_id}")
