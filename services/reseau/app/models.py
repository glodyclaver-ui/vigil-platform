"""Modèle de données de Vigil Réseau (schéma PostgreSQL « reseau »)."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class AccessProfile(Base):
    """Profil d'accès : identifiants SNMPv3 et clé SSH, chiffrés dans le coffre."""
    __tablename__ = "access_profiles"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    snmp_user: Mapped[str] = mapped_column(String(64))
    snmp_auth_proto: Mapped[str] = mapped_column(String(16), default="SHA-256")
    snmp_priv_proto: Mapped[str] = mapped_column(String(16), default="AES-128")
    snmp_secret: Mapped[bytes] = mapped_column(LargeBinary)            # coffre : {"auth", "priv"}
    ssh_user: Mapped[str] = mapped_column(String(64), default="vigil-backup")
    ssh_key_secret: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # coffre : clé privée
    ssh_public_key: Mapped[str] = mapped_column(Text, default="")
    # Compte de MODIFICATION (restauration, déploiement) : clé distincte, rangée à part dans le coffre (D1)
    ssh_write_user: Mapped[str] = mapped_column(String(64), default="vigil-admin")
    ssh_write_key_secret: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    ssh_write_public_key: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    created_by: Mapped[str] = mapped_column(String(64), default="")


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(63), unique=True)
    ip: Mapped[str] = mapped_column(String(45), unique=True)
    kind: Mapped[str] = mapped_column(String(16), default="switch")
    vendor: Mapped[str] = mapped_column(String(64), default="")
    site: Mapped[str] = mapped_column(String(80), default="")
    criticality: Mapped[str] = mapped_column(String(10), default="normale")
    profile_id: Mapped[str] = mapped_column(ForeignKey("access_profiles.id"))
    ssh_hostkey_fp: Mapped[str] = mapped_column(String(80), default="")   # confirmé au premier contact
    chassis_id: Mapped[str] = mapped_column(String(64), default="")
    sys_descr: Mapped[str] = mapped_column(String(160), default="")
    state: Mapped[str] = mapped_column(String(10), default="unknown")     # up | down | unknown
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    slow_polls: Mapped[int] = mapped_column(Integer, default=0)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    created_by: Mapped[str] = mapped_column(String(64), default="")


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(20))                       # down | latency
    severity: Mapped[str] = mapped_column(String(10))                   # crit | maj | min
    message: Mapped[str] = mapped_column(String(255))
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acked_by: Mapped[str] = mapped_column(String(64), default="")
    acked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)


class Discovery(Base):
    __tablename__ = "discoveries"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    seed_device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    depth: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(12), default="queued")   # queued | running | done | cancelled | failed
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    imported: Mapped[bool] = mapped_column(Boolean, default=False)


class AuditLog(Base):
    """Journal inaltérable du module (même principe que Vigil Sécurité : chaîne HMAC, ajout seul)."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    module: Mapped[str] = mapped_column(String(20), default="reseau")
    action: Mapped[str] = mapped_column(String(60))
    outcome: Mapped[str] = mapped_column(String(20))
    actor_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_label: Mapped[str] = mapped_column(String(320), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")
    details: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class ImportBatch(Base):
    """Lot d'équipements candidats (import CSV ou balayage d'un sous-réseau), en attente de validation humaine."""
    __tablename__ = "import_batches"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source: Mapped[str] = mapped_column(String(10))                     # csv | sweep
    status: Mapped[str] = mapped_column(String(12), default="testing")  # testing | ready | imported | failed
    profile_id: Mapped[str] = mapped_column(ForeignKey("access_profiles.id"))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    rows: Mapped[list] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Detection(Base):
    """Ce que repère la sonde passive ou l'analyse SNMP : nouvel appareil, usurpation ARP, DHCP pirate."""
    __tablename__ = "detections"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(20))                       # new_device | arp_spoof | rogue_dhcp
    severity: Mapped[str] = mapped_column(String(10))                   # crit | maj | min | info
    mac: Mapped[str] = mapped_column(String(17), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    summary: Mapped[str] = mapped_column(String(255))
    advice: Mapped[str] = mapped_column(String(255), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    switch: Mapped[str] = mapped_column(String(63), default="")         # où l'appareil est branché
    port: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(10), default="open")     # open | acked | known
    count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    handled_by: Mapped[str] = mapped_column(String(320), default="")


class KnownMac(Base):
    """Appareils connus (inventaire ou marqués « connu » par un administrateur) : ils ne déclenchent plus d'alerte."""
    __tablename__ = "known_macs"
    mac: Mapped[str] = mapped_column(String(17), primary_key=True)
    label: Mapped[str] = mapped_column(String(80), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    approved_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


# ====================================================================== Vigil Sauvegardes
class BackupVersion(Base):
    """Une version de configuration. Le texte complet (avec secrets) est scellé pour le collecteur seul ;
    l'API ne connaît que la version masquée (affichage, comparaison, téléchargement)."""
    __tablename__ = "backup_versions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, index=True)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    lines: Mapped[int] = mapped_column(Integer, default=0)
    masked: Mapped[str] = mapped_column(Text)
    sealed_raw: Mapped[bytes] = mapped_column(LargeBinary)
    trigger: Mapped[str] = mapped_column(String(20))       # planifiée | manuelle | déploiement | restauration
    taken_by: Mapped[str] = mapped_column(String(320), default="")
    compliance: Mapped[dict] = mapped_column(JSON, default=dict)   # {"failed": [id…], "passed": n}
    outside_vigil: Mapped[bool] = mapped_column(default=False)    # modifiée sans passer par Vigil


class ComplianceRule(Base):
    __tablename__ = "backup_rules"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(10))            # required | forbidden
    pattern: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(10), default="maj")
    advice: Mapped[str] = mapped_column(String(255), default="")
    enabled: Mapped[bool] = mapped_column(default=True)
    builtin: Mapped[bool] = mapped_column(default=False)


class Restore(Base):
    __tablename__ = "backup_restores"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    version_id: Mapped[str] = mapped_column(ForeignKey("backup_versions.id", ondelete="CASCADE"))
    requested_by: Mapped[str] = mapped_column(String(320))
    status: Mapped[str] = mapped_column(String(12), default="queued")   # queued|applying|verifying|confirmed|reverted|failed
    revert_timer_s: Mapped[int] = mapped_column(Integer, default=120)
    log: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Deployment(Base):
    """Déploiement de masse : quelques lignes de configuration sur plusieurs équipements."""
    __tablename__ = "backup_deployments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120))
    lines: Mapped[list] = mapped_column(JSON)
    device_ids: Mapped[list] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|rejected|running|done|stopped|cancelled
    created_by: Mapped[str] = mapped_column(String(64))
    created_by_email: Mapped[str] = mapped_column(String(320))
    approved_by: Mapped[str] = mapped_column(String(320), default="")
    preview: Mapped[dict] = mapped_column(JSON, default=dict)
    results: Mapped[dict] = mapped_column(JSON, default=dict)
    revert_timer_s: Mapped[int] = mapped_column(Integer, default=120)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
