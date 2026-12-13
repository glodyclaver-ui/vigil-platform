"""Passkeys (WebAuthn) : reconnaissance faciale ou empreinte vérifiée PAR L'APPAREIL.

Aucune donnée biométrique n'arrive au serveur : il reçoit seulement une signature,
vérifiée avec la clé publique enregistrée. `user_verification = required` impose que
l'appareil ait bien vérifié la personne (visage, empreinte ou code de l'appareil).
"""
import json

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (generate_authentication_options, generate_registration_options, options_to_json,
                      verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from ..deps import (ClientInfo, Principal, Services, client_info, current_principal, db_session, scopes_for, services)
from ..models import User, WebAuthnCredential, now_utc
from ..schemas import FlowIn, PasskeyRegisterIn, StepUpStartIn, StepUpVerifyIn, WebAuthnVerifyIn
from ..security import methods as mth
from ..security.rbac import CRITICAL
from ..security.tokens import STEPUP_AUDIENCE, TokenError
from .auth import GENERIC_LOGIN_ERROR, advance, fail, flows, locked_or_raise, required_factors

router = APIRouter(prefix="/auth", tags=["webauthn"])
UV = UserVerificationRequirement.REQUIRED


def _options(svc: Services, user: User | None):
    allow = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.id)) for c in (user.credentials if user else [])]
    return generate_authentication_options(rp_id=svc.settings.webauthn_rp_id, allow_credentials=allow or None,
                                           user_verification=UV)


def _verify_assertion(svc: Services, cred: WebAuthnCredential, credential: dict, challenge_b64: str) -> int:
    verified = verify_authentication_response(
        credential=credential, expected_challenge=base64url_to_bytes(challenge_b64),
        expected_rp_id=svc.settings.webauthn_rp_id, expected_origin=svc.settings.public_origin,
        credential_public_key=cred.public_key, credential_current_sign_count=cred.sign_count,
        require_user_verification=True)
    return verified.new_sign_count


async def _credential(session: AsyncSession, credential: dict) -> WebAuthnCredential | None:
    raw_id = str(credential.get("rawId") or credential.get("id") or "")
    return await session.get(WebAuthnCredential, raw_id) if raw_id else None


# --------------------------------------------------------------------- connexion
@router.post("/webauthn/login/options")
async def passkey_login_options(svc: Services = Depends(services), store=Depends(flows)) -> dict:
    """Connexion directe par passkey (l'appareil propose ses passkeys pour ce site)."""
    opts = _options(svc, None)
    flow = await store.create(purpose="login", user_id=None, satisfied=[], required=["webauthn"],
                              webauthn_challenge=bytes_to_base64url(opts.challenge))
    return {"flow_id": flow.id, "options": json.loads(options_to_json(opts))}


@router.post("/webauthn/flow/options")
async def flow_options(body: FlowIn, svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                       store=Depends(flows)) -> dict:
    """Étape « visage » d'un parcours déjà commencé (ex. admin après le code e-mail)."""
    flow = await store.get(body.flow_id, "login")
    if flow is None or flow.next != "webauthn" or flow.user_id is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    user = await session.get(User, flow.user_id)
    if user is None or not user.credentials:
        raise HTTPException(status.HTTP_409_CONFLICT, "Aucune passkey enregistrée pour ce compte.")
    opts = _options(svc, user)
    flow.webauthn_challenge = bytes_to_base64url(opts.challenge)
    await store.save(flow)
    return {"flow_id": flow.id, "options": json.loads(options_to_json(opts))}


@router.post("/webauthn/flow/verify")
async def flow_verify(body: WebAuthnVerifyIn, response: Response, svc: Services = Depends(services),
                      session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info),
                      store=Depends(flows)):
    flow = await store.get(body.flow_id, "login")
    if flow is None or flow.next != "webauthn" or not flow.webauthn_challenge:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    cred = await _credential(session, body.credential)
    if cred is None or (flow.user_id and cred.user_id != flow.user_id):
        await fail(session, svc, f"passkey:{client.device_id}", client, "login.webauthn", None, "unknown_credential")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)
    user = await session.get(User, cred.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)
    await locked_or_raise(svc, user.email, client)
    try:
        new_count = _verify_assertion(svc, cred, body.credential, flow.webauthn_challenge)
    except InvalidAuthenticationResponse:
        await fail(session, svc, user.email, client, "login.webauthn", user, "bad_assertion")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)
    if cred.sign_count and new_count and new_count <= cred.sign_count:
        # Compteur qui recule : clé probablement clonée.
        await fail(session, svc, user.email, client, "login.webauthn", user, "sign_count_regression")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)
    cred.sign_count, cred.last_used_at = new_count, now_utc()
    if flow.user_id is None:   # connexion directe par passkey : on connaît maintenant le compte
        flow.user_id = user.id
        flow.required = required_factors(user, "webauthn")
    flow.satisfied.append("webauthn")
    flow.webauthn_challenge = None
    await session.flush()
    return await advance(session, svc, response, store, flow, user, client)


# --------------------------------------------------------------------- enregistrement
@router.post("/webauthn/register/options")
async def register_options(principal: Principal = Depends(current_principal), svc: Services = Depends(services)) -> dict:
    user = principal.user
    opts = generate_registration_options(
        rp_id=svc.settings.webauthn_rp_id, rp_name=svc.settings.webauthn_rp_name,
        user_id=user.id.encode(), user_name=user.email, user_display_name=user.display_name or user.email,
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED,
                                                               user_verification=UV),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.id)) for c in user.credentials])
    await svc.redis.set(f"wa:reg:{user.id}", bytes_to_base64url(opts.challenge), ex=300)
    return json.loads(options_to_json(opts))


def _may_add_factor(principal: Principal, step_up: str | None, svc: Services) -> bool:
    """Revue de sécurité (faille n°3) : ajouter un facteur exige une preuve forte récente.

    Sinon, un attaquant qui n'a que le mot de passe pourrait enregistrer SON téléphone.
    Exception : la toute première passkey, pendant l'inscription (compte de moins de 15 min).
    """
    user = principal.user
    created = user.created_at if user.created_at.tzinfo else user.created_at.replace(tzinfo=now_utc().tzinfo)
    if not user.credentials and not user.totp_secret and (now_utc() - created).total_seconds() < 900:
        return True
    # Récupération : session ouverte avec un code de secours il y a moins de 15 min -> remplacer le facteur perdu
    if "recovery" in principal.amr and now_utc().timestamp() - principal.claims.get("iat", 0) < 900:
        return True
    if not step_up:
        return False
    try:
        claims = svc.tokens.decode(step_up, STEPUP_AUDIENCE)
    except TokenError:
        return False
    return claims["sub"] == user.id and claims.get("act") == "factors:add"


@router.post("/webauthn/register/verify", status_code=status.HTTP_201_CREATED)
async def register_verify(body: PasskeyRegisterIn, principal: Principal = Depends(current_principal),
                          x_step_up: str | None = Header(default=None), svc: Services = Depends(services),
                          session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info)) -> dict:
    if not _may_add_factor(principal, x_step_up, svc):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Confirme d'abord ton identité pour ajouter une passkey.",
                            headers={"X-Step-Up-Required": "factors:add"})
    challenge = await svc.redis.getdel(f"wa:reg:{principal.user.id}")
    if not challenge:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Défi expiré. Recommence.")
    try:
        verified = verify_registration_response(
            credential=body.credential, expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=svc.settings.webauthn_rp_id, expected_origin=svc.settings.public_origin,
            require_user_verification=True)
    except InvalidRegistrationResponse:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Passkey refusée.")
    cred = WebAuthnCredential(id=bytes_to_base64url(verified.credential_id), user_id=principal.user.id,
                              public_key=verified.credential_public_key, sign_count=verified.sign_count, name=body.name)
    session.add(cred)
    await svc.audit.append(session, action="factor.add", outcome="success", actor_id=principal.user.id,
                           actor_label=principal.user.email, ip=client.ip, user_agent=client.user_agent,
                           details={"type": "passkey", "name": body.name})
    await session.commit()
    await svc.mailer.send_notice(principal.user.email, "Nouvelle passkey ajoutée à ton compte Vigil",
                                 f"Une passkey « {body.name} » vient d'être ajoutée depuis {client.ip}.")
    return {"id": cred.id, "name": cred.name}


# --------------------------------------------------------------------- double validation
@router.post("/stepup/start")
async def stepup_start(body: StepUpStartIn, principal: Principal = Depends(current_principal),
                       svc: Services = Depends(services), store=Depends(flows), client: ClientInfo = Depends(client_info)) -> dict:
    """Code e-mail + visage pour une action critique précise (supprimer, restaurer, changer des droits…)."""
    if body.action == "factors:add":
        required = ["otp"] + (["webauthn"] if principal.user.credentials else [])
    elif body.action in CRITICAL and body.action in principal.permissions:
        if not principal.user.credentials:
            raise HTTPException(status.HTTP_409_CONFLICT, "Enregistre d'abord une passkey (reconnaissance faciale).")
        required = ["otp", "webauthn"]
    else:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Action inconnue ou non autorisée.")
    if "recovery" in principal.amr and "otp" not in principal.amr:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Session de récupération : enregistrez d'abord un nouveau visage, puis reconnectez-vous.")
    user = principal.user
    method = body.method or ("totp" if user.preferred_method == "totp" and user.totp_secret else "email")
    if method == "totp" and not user.totp_secret:
        raise HTTPException(status.HTTP_409_CONFLICT, "Aucune application d'authentification n'est configurée.")
    if method == "email" and not await svc.otp.can_send(user.id):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Trop de codes envoyés. Réessaie dans une heure.")
    flow = await store.create(purpose="stepup", user_id=user.id, required=required,
                              action=body.action, target=body.target, method=method)
    code = None
    if method == "email":
        challenge, code = await svc.otp.create(user.id, "stepup", {"flow": flow.id})
        flow.otp_challenge = challenge
    out: dict = {"flow_id": flow.id, "required": required, "expires_in": svc.settings.login_flow_ttl_seconds,
                 "method": method, "methods": ["email"] + (["totp"] if user.totp_secret else [])}
    if "webauthn" in required:
        opts = _options(svc, principal.user)
        flow.webauthn_challenge = bytes_to_base64url(opts.challenge)
        out["webauthn_options"] = json.loads(options_to_json(opts))
    await store.save(flow)
    if code:
        await svc.mailer.send_otp(user.email, code, client.user_agent[:80], client.ip, "maintenant (double validation)")
    return out


@router.post("/stepup/verify")
async def stepup_verify(body: StepUpVerifyIn, principal: Principal = Depends(current_principal),
                        svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                        store=Depends(flows), client: ClientInfo = Depends(client_info)) -> dict:
    flow = await store.get(body.flow_id, "stepup")
    if flow is None or flow.user_id != principal.user.id or (flow.method != "totp" and not flow.otp_challenge):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Double validation expirée. Recommence.")
    await locked_or_raise(svc, principal.user.email, client)
    amr = ["otp"]
    if flow.method == "totp":
        user = principal.user
        step = mth.totp_check(mth.open_secret(user.totp_secret, user.id, svc.settings.otp_hmac_key), body.code,
                              user.totp_last_step) if user.totp_secret else None
        if step is None:
            await fail(session, svc, user.email, client, "stepup.totp", user, "bad_code")
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Code incorrect.")
        user.totp_last_step = step
        amr.append("totp")
    else:
        otp = await svc.otp.verify(flow.otp_challenge, body.code, "stepup")
        if not otp.ok:
            await fail(session, svc, principal.user.email, client, "stepup.otp", principal.user, "bad_code")
            if otp.exhausted or otp.expired:
                await store.delete(flow.id)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Code incorrect.")
    if "webauthn" in flow.required:
        cred = await _credential(session, body.credential)
        try:
            if cred is None or cred.user_id != principal.user.id:
                raise InvalidAuthenticationResponse("credential")
            cred.sign_count = _verify_assertion(svc, cred, body.credential, flow.webauthn_challenge or "")
            cred.last_used_at = now_utc()
        except InvalidAuthenticationResponse:
            await store.delete(flow.id)
            await fail(session, svc, principal.user.email, client, "stepup.webauthn", principal.user, "bad_assertion")
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Visage non vérifié.")
        amr.append("webauthn")
    await store.delete(flow.id)
    token = svc.tokens.issue_stepup(principal.user.id, flow.action, flow.target, amr)
    await svc.audit.append(session, action="stepup", outcome="success", actor_id=principal.user.id,
                           actor_label=principal.user.email, ip=client.ip, user_agent=client.user_agent,
                           details={"action": flow.action, "target": flow.target, "amr": amr})
    await session.commit()
    return {"step_up_token": token, "expires_in": svc.settings.stepup_ttl_seconds}
