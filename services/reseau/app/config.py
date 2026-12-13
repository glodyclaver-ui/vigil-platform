"""Configuration de Vigil Réseau : uniquement des variables d'environnement (.env), aucun secret dans le code."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_env: str = "production"
    database_url: str
    redis_url: str
    # Vigil Sécurité : émetteur des jetons, clé publique (JWKS) et droits actuels (introspection)
    auth_issuer: str
    auth_internal_url: str = "http://auth:8000"
    # Coffre : l'API n'a que la clé PUBLIQUE (elle chiffre), le collecteur seul a la clé privée (il déchiffre).
    vault_public_key_pem_b64: str = ""
    vault_private_key_pem_b64: str = ""
    audit_hmac_key: str = ""

    # Garde-fous de la collecte et de la découverte
    poll_interval_seconds: float = 5.0
    down_after_failures: int = 3
    latency_alert_ms: float = 100.0
    device_timeout_seconds: float = 3.0
    discovery_max_depth: int = 3
    discovery_max_nodes: int = 200
    discovery_concurrency: int = 4
    test_result_ttl_seconds: int = 600
    metrics_points: int = 360
    topology_refresh_minutes: float = 10.0
    sweep_min_prefix: int = 22          # balayage : 1024 adresses au plus

    # Notifications (facultatives). Aucune adresse n'est lue depuis un équipement.
    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    mail_from: str = "vigil-reseau@vigil.local"
    notify_email_to: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    discord_webhook_url: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
