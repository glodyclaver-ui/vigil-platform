"""Demander une tâche au collecteur et attendre sa réponse (l'API ne touche jamais le réseau)."""
import asyncio
import json
import uuid

from fastapi import HTTPException, status

JOBS = "reseau:jobs"


async def submit(redis, kind: str, payload: dict) -> str:
    job_id = str(uuid.uuid4())
    await redis.rpush(JOBS, json.dumps({"kind": kind, "job_id": job_id, **payload}))
    return job_id


async def wait(redis, job_id: str, timeout: float = 20.0) -> dict:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        raw = await redis.get(f"reseau:job:{job_id}")
        if raw:
            return json.loads(raw)
        await asyncio.sleep(0.2)
    raise HTTPException(status.HTTP_504_GATEWAY_TIMEOUT, "Le collecteur n'a pas répondu à temps.")
