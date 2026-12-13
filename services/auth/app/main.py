"""Point d'entrée de Vigil Auth."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from redis.asyncio import Redis

from .config import Settings, get_settings
from .db import make_engine, make_sessionmaker
from .deps import Services
from .mail import Mailer
from .routers import account, admin, auth, webauthn, wellknown
from .security.audit import AuditService
from .security.headers import SecurityHeadersMiddleware
from .security.otp import OtpService
from .security.ratelimit import BruteForceGuard
from .security.tokens import SigningKey, TokenService

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def build_services(settings: Settings, redis: Redis | None = None, sessions=None) -> Services:
    redis = redis or Redis.from_url(settings.redis_url, decode_responses=True)
    sessions = sessions or make_sessionmaker(make_engine(settings.database_url))
    key = SigningKey.from_pem_b64(settings.signing_key_pem_b64)
    return Services(
        settings=settings, sessions=sessions, redis=redis,
        tokens=TokenService(key, settings.public_origin, settings.access_ttl_seconds, settings.stepup_ttl_seconds),
        otp=OtpService(redis, settings.otp_hmac_key, settings.otp_ttl_seconds, settings.otp_max_attempts,
                       settings.otp_sends_per_hour),
        guard=BruteForceGuard(redis, settings.max_failed_attempts, settings.failure_window_seconds,
                              settings.lockout_steps_seconds, settings.distributed_attack_threshold),
        audit=AuditService(settings.audit_hmac_key),
        mailer=Mailer(settings.smtp_host, settings.smtp_port, settings.mail_from),
    )


def create_app(svc: Services | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not hasattr(app.state, "services"):
            app.state.services = build_services(get_settings())
        yield

    app = FastAPI(title="Vigil Auth", lifespan=lifespan,
                  # documentation interactive désactivée en production (surface d'attaque inutile)
                  docs_url=None, redoc_url=None, openapi_url=None)
    if svc is not None:
        app.state.services = svc
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception):
        # Jamais de trace technique dans la réponse : elle reste dans les journaux du serveur.
        logging.getLogger("vigil").exception("Erreur non gérée", exc_info=exc)
        return JSONResponse({"detail": "Erreur interne."}, status_code=500)

    for r in (auth.router, webauthn.router, account.router, admin.router, wellknown.router):
        app.include_router(r)
    return app


app = create_app()
