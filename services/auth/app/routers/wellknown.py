"""Clés publiques pour les autres modules : ils vérifient les jetons sans connaître la clé privée."""
from fastapi import APIRouter, Depends

from ..deps import Services, services

router = APIRouter(tags=["oidc"])


@router.get("/.well-known/jwks.json")
async def jwks(svc: Services = Depends(services)) -> dict:
    return {"keys": [svc.tokens.key.jwk()]}


@router.get("/.well-known/openid-configuration")
async def discovery(svc: Services = Depends(services)) -> dict:
    o = svc.settings.public_origin
    return {"issuer": o, "jwks_uri": f"{o}/.well-known/jwks.json",
            "id_token_signing_alg_values_supported": ["EdDSA"], "token_endpoint_auth_methods_supported": ["none"],
            "claims_supported": ["sub", "email", "roles", "amr", "sid"]}
