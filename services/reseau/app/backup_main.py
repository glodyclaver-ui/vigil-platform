"""API de Vigil Sauvegardes : conteneur séparé (même image que Vigil Réseau, inventaire commun)."""
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .config import get_settings
from .deps import Services
from .headers import SecurityHeadersMiddleware
from .main import build_services
from .routers import sauvegardes


def create_app(svc: Services | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not hasattr(app.state, "services"):
            app.state.services = build_services(get_settings())
        yield

    app = FastAPI(title="Vigil Sauvegardes", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    if svc is not None:
        app.state.services = svc
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception):
        logging.getLogger("vigil").exception("Erreur non gérée", exc_info=exc)
        return JSONResponse({"detail": "Erreur interne."}, status_code=500)

    app.include_router(sauvegardes.router)
    return app


app = create_app()
