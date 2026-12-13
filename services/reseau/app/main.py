"""Point d'entrée de l'API Vigil Réseau (le collecteur est un processus séparé : python -m app.collector)."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from redis.asyncio import Redis

from .audit import AuditService
from .authz import AuthClient
from .config import Settings, get_settings
from .db import make_engine, make_sessionmaker
from .deps import Services
from .headers import SecurityHeadersMiddleware
from .routers import discovery, extended, inventory, monitoring
from .vault import VaultWriter

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def build_services(s: Settings) -> Services:
    return Services(settings=s, sessions=make_sessionmaker(make_engine(s.database_url)),
                    redis=Redis.from_url(s.redis_url, decode_responses=True),
                    auth=AuthClient(s.auth_internal_url, s.auth_issuer), vault=VaultWriter(s.vault_public_key_pem_b64),
                    audit=AuditService(s.audit_hmac_key))


def create_app(svc: Services | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not hasattr(app.state, "services"):
            app.state.services = build_services(get_settings())
        yield

    app = FastAPI(title="Vigil Réseau", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    if svc is not None:
        app.state.services = svc
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception):
        logging.getLogger("vigil").exception("Erreur non gérée", exc_info=exc)
        return JSONResponse({"detail": "Erreur interne."}, status_code=500)

    for r in (monitoring.router, inventory.router, extended.router, discovery.router, discovery.topology):
        app.include_router(r)
    return app


app = create_app()
