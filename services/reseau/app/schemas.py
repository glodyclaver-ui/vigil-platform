"""Formats d'entrée : tout est validé strictement (champs inconnus refusés, longueurs bornées)."""
import ipaddress
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _ip(v: str) -> str:
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise ValueError("Adresse IP invalide.")


class TestIn(Strict):
    ip: str = Field(max_length=45)
    profile_id: str = Field(max_length=36)
    _v = field_validator("ip")(_ip)


class DeviceIn(Strict):
    name: str = Field(max_length=63)
    ip: str = Field(max_length=45)
    kind: str = Field(default="switch", pattern="^(switch|routeur|pare-feu|wifi|autre)$")
    site: str = Field(default="", max_length=80)
    criticality: str = Field(default="normale", pattern="^(basse|normale|critique)$")
    profile_id: str = Field(max_length=36)
    confirmed_fingerprint: str = Field(max_length=80, pattern=r"^SHA256:[A-Za-z0-9+/=]{20,60}$")
    _v = field_validator("ip")(_ip)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not NAME.match(v):
            raise ValueError("Nom : lettres, chiffres, point, tiret ou souligné (63 caractères au plus).")
        return v


class ProfileIn(Strict):
    name: str = Field(min_length=2, max_length=80)
    snmp_user: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    snmp_auth: str = Field(min_length=12, max_length=128)
    snmp_priv: str = Field(min_length=12, max_length=128)
    ssh_user: str = Field(default="vigil-backup", max_length=64, pattern=r"^[A-Za-z0-9._-]+$")


class RangesIn(Strict):
    ranges: list[str] = Field(min_length=1, max_length=50)


class DiscoveryIn(Strict):
    seed_device_id: str = Field(max_length=36)
    depth: int = Field(default=1, ge=1, le=3)


class ImportIn(Strict):
    chassis: list[str] = Field(min_length=1, max_length=200)
    fingerprints: dict[str, str]          # châssis -> empreinte confirmée à l'œil
    site: str = Field(default="", max_length=80)


class CsvImportIn(Strict):
    csv: str = Field(min_length=10, max_length=65_536)
    profile_id: str = Field(max_length=36)


class SweepIn(Strict):
    cidr: str = Field(max_length=49)
    profile_id: str = Field(max_length=36)


class BatchItem(Strict):
    ip: str = Field(max_length=45)
    name: str | None = Field(default=None, max_length=63)
    fingerprint: str = Field(max_length=80, pattern=r"^SHA256:[A-Za-z0-9+/=]{20,60}$")
    _v = field_validator("ip")(_ip)


class BatchConfirmIn(Strict):
    items: list[BatchItem] = Field(min_length=1, max_length=500)
    site: str = Field(default="", max_length=80)


class DhcpServersIn(Strict):
    servers: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("servers")
    @classmethod
    def _ips(cls, v: list[str]) -> list[str]:
        return [_ip(x) for x in v]


class DevicePatchIn(Strict):
    name: str | None = Field(default=None, max_length=63)
    site: str | None = Field(default=None, max_length=80)
    kind: str | None = Field(default=None, pattern="^(switch|routeur|pare-feu|wifi|autre)$")
    criticality: str | None = Field(default=None, pattern="^(basse|normale|critique)$")

    @field_validator("name")
    @classmethod
    def _name(cls, v):
        if v is not None and not NAME.match(v):
            raise ValueError("Nom : lettres, chiffres, point, tiret ou souligné (63 caractères au plus).")
        return v


class FingerprintIn(Strict):
    fingerprint: str = Field(max_length=80, pattern=r"^SHA256:[A-Za-z0-9+/=]{20,60}$")


# ---------------------------------------------------------------------- Vigil Sauvegardes
class BackupRunIn(Strict):
    device_ids: list[str] = Field(default_factory=list, max_length=500)


class RestoreIn(Strict):
    device_id: str = Field(max_length=36)
    version_id: str = Field(max_length=36)


class DeploymentIn(Strict):
    name: str = Field(min_length=3, max_length=120)
    lines: list[str] = Field(min_length=1, max_length=50)
    device_ids: list[str] = Field(min_length=1, max_length=200)


class RuleIn(Strict):
    name: str = Field(min_length=3, max_length=120)
    kind: str = Field(pattern="^(required|forbidden)$")
    pattern: str = Field(min_length=1, max_length=200)
    severity: str = Field(default="maj", pattern="^(crit|maj|min)$")
    advice: str = Field(default="", max_length=255)


class RulePatchIn(Strict):
    enabled: bool


class BackupSettingsIn(Strict):
    interval_minutes: int = Field(ge=15, le=1440)
    revert_timer_s: int = Field(ge=60, le=900)
