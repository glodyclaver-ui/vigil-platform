"""Inscription, connexion (mot de passe → code → visage), rafraîchissement, déconnexion."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..deps import REFRESH_COOKIE, ClientInfo, Services, client_info, db_session, require_same_origin, scopes_for, services
from ..flows import Flow, FlowStore
from ..models import RecoveryCode, User, UserRole, now_utc
from ..schemas import FlowOut, LoginIn, MethodIn, OtpIn, RecoveryIn, RegisterIn, TokenOut
from ..security import methods as mth
from ..security.passwords import hash_password, is_pwned, needs_rehash, policy_errors, verify_password
from ..security.rbac import STRONG_AUTH_ROLES
from ..sessions import clear_refresh_cookie, ensure_device_cookie, open_session, revoke_family, rotate

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Identifiants incorrects."
GENERIC_LOCKED = "Trop de tentatives. Réessaie plus tard."


def flows(svc: Services = Depends(services)) -> FlowStore:
    return FlowStore(svc.redis, svc.settings.login_flow_ttl_seconds)


def required_factors(user: User, first: str) -> list[str]:
    strong = any(r.role in STRONG_AUTH_ROLES for r in user.roles)
    if first == "pwd":
        # Admin : le visage est exigé dès qu'une passkey existe. Sans passkey, la session est ouverte
        # mais aucune permission d'administration n'est utilisable tant que le visage n'est pas activé.
        return ["pwd", "otp"] + (["webauthn"] if strong and user.credentials else [])
    return ["webauthn"] + (["otp"] if strong else [])


async def locked_or_raise(svc: Services, account: str, client: ClientInfo) -> None:
    wait = await svc.guard.retry_after(scopes_for(account, client))
    if wait:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, GENERIC_LOCKED, headers={"Retry-After": str(wait)})


async def send_login_otp(svc: Services, flow: Flow, user: User, client: ClientInfo, store: FlowStore) -> None:
    if not await svc.otp.can_send(user.id):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Trop de codes envoyés. Réessaie dans une heure.")
    challenge, code = await svc.otp.create(user.id, flow.purpose, {"flow": flow.id})
    flow.otp_challenge = challenge
    await store.save(flow)
    await svc.mailer.send_otp(user.email, code, client.user_agent[:80] or "appareil inconnu", client.ip,
                              datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC"))


async def recovery_left(session: AsyncSession, user_id: str) -> int:
    return (await session.execute(select(func.count()).select_from(RecoveryCode)
                                  .where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None)))).scalar_one()


async def flow_methods(session: AsyncSession, user: User, flow: Flow) -> list[str]:
    """Méthodes proposées par « Essayer une autre méthode » à l'étape en cours."""
    out = []
    if flow.next == "otp":
        out.append("email")
        if user.totp_secret:
            out.append("totp")
    # code de secours : seulement après le mot de passe (jamais comme unique facteur)
    if flow.next in ("otp", "webauthn") and "pwd" in flow.satisfied and await recovery_left(session, user.id):
        out.append("recovery")
    return out


async def advance(session: AsyncSession, svc: Services, response: Response, store: FlowStore, flow: Flow,
                  user: User, client: ClientInfo) -> TokenOut | FlowOut:
    """Passe à l'étape suivante du parcours, ou ouvre la session quand tout est prouvé."""
    nxt = flow.next
    if nxt == "otp" and not flow.method:
        # méthode habituelle de la personne (comme chez Google), modifiable par « Essayer une autre méthode »
        flow.method = "totp" if user.preferred_method == "totp" and user.totp_secret else "email"
    if nxt == "otp" and flow.method == "email" and flow.otp_challenge is None:
        await send_login_otp(svc, flow, user, client, store)
    if nxt != "done":
        await store.save(flow)
        return FlowOut(flow_id=flow.id, next=nxt, expires_in=svc.settings.login_flow_ttl_seconds,
                       method=flow.method if nxt == "otp" else None, methods=await flow_methods(session, user, flow))
    await store.delete(flow.id)
    await svc.guard.register_success(scopes_for(user.email, client))
    amr = [f for f in flow.satisfied] + [p for p in flow.proofs if p not in flow.satisfied]
    new_device = ensure_device_cookie(response, client)
    token = await open_session(session, svc, response, user, amr, client)
    await svc.audit.append(session, action="login", outcome="success", actor_id=user.id, actor_label=user.email,
                           ip=client.ip, user_agent=client.user_agent,
                           details={"amr": amr, "admin": any(r.role in STRONG_AUTH_ROLES for r in user.roles)})
    await session.commit()
    if new_device:
        await svc.mailer.send_notice(user.email, "Nouvel appareil connecté à ton compte Vigil",
                                     f"Connexion depuis un nouvel appareil : {client.user_agent[:80]} ({client.ip}).")
    return token


async def fail(session: AsyncSession, svc: Services, account: str, client: ClientInfo, action: str,
               user: User | None, reason: str) -> None:
    locked_for = await svc.guard.register_failure(scopes_for(account, client))
    await svc.audit.append(session, action=action, outcome="failure", actor_id=user.id if user else None,
                           actor_label=account, ip=client.ip, user_agent=client.user_agent,
                           details={"reason": reason, "locked_for": locked_for})
    await session.commit()


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.post("/register", status_code=status.HTTP_202_ACCEPTED)
async def register(body: RegisterIn, svc: Services = Depends(services), session: AsyncSession = Depends(db_session),
                   client: ClientInfo = Depends(client_info)) -> dict:
    email = body.email.lower()
    errors = policy_errors(body.password, email, svc.settings.min_password_length)
    if svc.settings.check_pwned_passwords and await is_pwned(body.password):
        errors.append("Ce mot de passe apparaît dans des fuites de données connues.")
    if errors:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, {"password": errors})
    existing = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is None:
        user = User(email=email, display_name=body.display_name, password_hash=hash_password(body.password))
        user.roles.append(UserRole(role="lecteur"))
        session.add(user)
        await session.flush()
        await svc.audit.append(session, action="register", outcome="success", actor_id=user.id, actor_label=email,
                               ip=client.ip, user_agent=client.user_agent)
        await session.commit()
        await svc.mailer.send_notice(email, "Bienvenue sur Vigil", "Ton compte est créé. Active la reconnaissance faciale à ta première connexion.")
    else:
        # Même réponse qu'une inscription réussie : on ne révèle pas que l'adresse existe déjà.
        await svc.mailer.send_notice(email, "Tentative d'inscription sur Vigil",
                                     "Quelqu'un a essayé de créer un compte avec ton adresse, qui en a déjà un.")
    return {"detail": "Si l'adresse est valide, un e-mail vient d'être envoyé."}


@router.post("/login")
async def login(body: LoginIn, response: Response, svc: Services = Depends(services),
                session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info),
                store: FlowStore = Depends(flows)) -> FlowOut:
    email = body.email.lower()
    await locked_or_raise(svc, email, client)
    user = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    ok = verify_password(user.password_hash if user else None, body.password)   # temps constant
    if not ok or user is None or not user.is_active:
        await fail(session, svc, email, client, "login.password", user, "bad_credentials")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
        await session.commit()
    flow = await store.create(purpose="login", user_id=user.id, satisfied=["pwd"], required=required_factors(user, "pwd"))
    result = await advance(session, svc, response, store, flow, user, client)
    if not isinstance(result, FlowOut):   # le mot de passe seul n'ouvre jamais de session
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Erreur interne.")
    return result


@router.post("/otp/verify")
async def verify_otp(body: OtpIn, response: Response, svc: Services = Depends(services),
                     session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info),
                     store: FlowStore = Depends(flows)) -> TokenOut | FlowOut:
    flow = await store.get(body.flow_id, "login")
    if flow is None or flow.next != "otp" or (flow.method != "totp" and flow.otp_challenge is None):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    user = await session.get(User, flow.user_id)
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    await locked_or_raise(svc, user.email, client)
    if flow.method == "totp":
        step = mth.totp_check(mth.open_secret(user.totp_secret, user.id, svc.settings.otp_hmac_key), body.code,
                              user.totp_last_step) if user.totp_secret else None
        if step is None:
            await fail(session, svc, user.email, client, "login.totp", user, "bad_code")
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, {"message": "Code de l'application incorrect."})
        user.totp_last_step = step              # le même code ne resservira pas
        flow.satisfied.append("otp")
        flow.proofs.append("totp")
        return await advance(session, svc, response, store, flow, user, client)
    if flow.otp_challenge is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    result = await svc.otp.verify(flow.otp_challenge, body.code, "login")
    if not result.ok:
        await fail(session, svc, user.email, client, "login.otp", user, "expired" if result.expired else "bad_code")
        if result.exhausted or result.expired:
            await store.delete(flow.id)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Code expiré ou trop d'essais. Recommence la connexion.")
        left = svc.settings.otp_max_attempts - (result.data or {}).get("attempts", 0)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, {"message": "Code incorrect.", "attempts_left": left})
    flow.satisfied.append("otp")
    flow.otp_challenge = None
    return await advance(session, svc, response, store, flow, user, client)


@router.post("/flow/method")
async def choose_method(body: MethodIn, response: Response, svc: Services = Depends(services),
                        session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info),
                        store: FlowStore = Depends(flows)) -> FlowOut:
    """« Essayer une autre méthode » : e-mail, application d'authentification ou code de secours."""
    flow = await store.get(body.flow_id, "login")
    user = await session.get(User, flow.user_id) if flow and flow.user_id else None
    if flow is None or user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    if body.method not in await flow_methods(session, user, flow):
        raise HTTPException(status.HTTP_409_CONFLICT, "Méthode non disponible pour ce compte.")
    flow.method = body.method
    if body.method == "email" and flow.otp_challenge is None:
        await send_login_otp(svc, flow, user, client, store)
    await store.save(flow)
    return FlowOut(flow_id=flow.id, next=flow.next, expires_in=svc.settings.login_flow_ttl_seconds, method=body.method,
                   methods=await flow_methods(session, user, flow))


@router.post("/recovery/verify")
async def verify_recovery(body: RecoveryIn, response: Response, svc: Services = Depends(services),
                          session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info),
                          store: FlowStore = Depends(flows)) -> TokenOut | FlowOut:
    """Code de secours (téléphone perdu…). Ouvre une session LIMITÉE : pas de pouvoir d'administration,
    pas de double validation ; elle sert à enregistrer un nouveau visage ou une nouvelle application."""
    flow = await store.get(body.flow_id, "login")
    user = await session.get(User, flow.user_id) if flow and flow.user_id else None
    if flow is None or user is None or flow.method != "recovery" or "pwd" not in flow.satisfied:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Parcours expiré. Recommence la connexion.")
    await locked_or_raise(svc, user.email, client)
    digest = mth.recovery_digest(body.code, user.id, svc.settings.otp_hmac_key)
    used = (await session.execute(update(RecoveryCode).where(RecoveryCode.user_id == user.id, RecoveryCode.digest == digest,
                                                             RecoveryCode.used_at.is_(None))
                                  .values(used_at=now_utc()).returning(RecoveryCode.id))).first()   # usage unique, atomique
    if not used or not mth.normalize_recovery(body.code):
        await fail(session, svc, user.email, client, "login.recovery", user, "bad_code")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, {"message": "Code de secours incorrect ou déjà utilisé."})
    flow.satisfied.append("recovery")
    flow.required = ["pwd", "recovery"]
    left = await recovery_left(session, user.id)
    await svc.audit.append(session, action="login.recovery", outcome="alert", actor_id=user.id, actor_label=user.email,
                           ip=client.ip, user_agent=client.user_agent, details={"left": left})
    await svc.mailer.send_notice(user.email, "Code de secours utilisé sur ton compte Vigil",
                                 f"Un code de secours vient d'ouvrir une session ({client.user_agent[:80]}, {client.ip}). "
                                 f"Il t'en reste {left}. Si ce n'était pas toi, préviens immédiatement l'équipe sécurité.")
    return await advance(session, svc, response, store, flow, user, client)


@router.post("/refresh", dependencies=[Depends(require_same_origin)])
async def refresh(request: Request, response: Response, svc: Services = Depends(services),
                  session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info)) -> TokenOut:
    raw = request.cookies.get(REFRESH_COOKIE)
    if not raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session absente.")
    result = await rotate(session, svc, response, raw, client)
    if result.reuse:
        await svc.audit.append(session, action="refresh.reuse_detected", outcome="blocked", ip=client.ip,
                               user_agent=client.user_agent, details={"session": result.family})
        await session.commit()
        clear_refresh_cookie(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session fermée par sécurité.")
    if result.token is None:
        clear_refresh_cookie(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expirée.")
    await session.commit()
    return result.token


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_same_origin)])
async def logout(request: Request, response: Response, svc: Services = Depends(services),
                 session: AsyncSession = Depends(db_session), client: ClientInfo = Depends(client_info)) -> Response:
    raw = request.cookies.get(REFRESH_COOKIE)
    if raw:
        from ..models import RefreshToken
        from ..security.tokens import hash_refresh_token
        rt = (await session.execute(select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(raw, svc.settings.refresh_pepper)))).scalar_one_or_none()
        if rt:
            await revoke_family(session, svc, rt.family_id)
            await svc.audit.append(session, action="logout", outcome="success", actor_id=rt.user_id,
                                   ip=client.ip, user_agent=client.user_agent)
            await session.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    clear_refresh_cookie(response)
    return response
