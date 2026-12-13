from pydantic import BaseModel, ConfigDict, EmailStr, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterIn(Strict):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    display_name: str = Field(default="", max_length=120)


class LoginIn(Strict):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class OtpIn(Strict):
    flow_id: str = Field(min_length=10, max_length=100)
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class FlowIn(Strict):
    flow_id: str = Field(min_length=10, max_length=100)


class WebAuthnVerifyIn(Strict):
    flow_id: str = Field(min_length=10, max_length=100)
    credential: dict


class PasskeyRegisterIn(Strict):
    credential: dict
    name: str = Field(default="Passkey", max_length=80)


class StepUpStartIn(Strict):
    action: str = Field(max_length=60)
    target: str = Field(default="", max_length=120)
    method: str = Field(default="", pattern=r"^(|email|totp)$")    # vide = méthode préférée


class StepUpVerifyIn(Strict):
    flow_id: str = Field(min_length=10, max_length=100)
    code: str = Field(pattern=r"^\d{6}$")
    credential: dict


class RolesIn(Strict):
    roles: list[str] = Field(max_length=10)


class ReportIn(Strict):
    session_id: str | None = Field(default=None, max_length=36)
    reason: str = Field(default="unknown", pattern=r"^(unknown|lost_device|other)$")
    comment: str = Field(default="", max_length=500)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int


class FlowOut(BaseModel):
    flow_id: str
    next: str               # "otp" | "webauthn" | "done"
    expires_in: int
    method: str | None = None            # pour "otp" : "email" ou "totp"
    methods: list[str] = []              # autres méthodes possibles à cette étape (« Essayer une autre méthode »)


class MethodIn(Strict):
    flow_id: str = Field(min_length=10, max_length=100)
    method: str = Field(pattern=r"^(email|totp|recovery)$")


class RecoveryIn(Strict):
    flow_id: str = Field(min_length=10, max_length=100)
    code: str = Field(min_length=8, max_length=12)


class TotpEnableIn(Strict):
    code: str = Field(pattern=r"^\d{6}$")


class PreferredIn(Strict):
    method: str = Field(pattern=r"^(email|totp)$")
