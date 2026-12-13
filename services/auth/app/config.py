"""Configuration lue uniquement dans l'environnement (fichier .env via docker compose).

Aucun secret n'a de valeur par défaut : l'application refuse de démarrer s'il manque.
"""
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_env: str = "production"
    public_origin: str = Field(..., description="Origine publique, ex. https://localhost:8443")
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "Vigil"

    database_url: str
    redis_url: str

    # Secrets (obligatoires)
    signing_key_pem_b64: str
    otp_hmac_key: str
    refresh_pepper: str
    audit_hmac_key: str

    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    mail_from: str = "no-reply@vigil.local"
    check_pwned_passwords: bool = False

    # Politique (valeurs du cahier des charges)
    access_ttl_seconds: int = 900          # JWT : 15 min
    refresh_ttl_days: int = 7
    otp_ttl_seconds: int = 300             # OTP : 5 min maximum
    otp_max_attempts: int = 3              # puis le défi est détruit
    otp_sends_per_hour: int = 5
    max_failed_attempts: int = 3           # puis blocage temporaire
    lockout_steps_seconds: list[int] = [60, 900, 3600, 86400]
    failure_window_seconds: int = 900
    distributed_attack_threshold: int = 50  # échecs, tous comptes, en 5 min
    stepup_ttl_seconds: int = 300
    login_flow_ttl_seconds: int = 300
    min_password_length: int = 12
    trusted_proxy_cidrs: list[str] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32"]

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
