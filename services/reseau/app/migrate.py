"""Schéma « reseau », protection du journal, plages autorisées et données de démonstration.

Exécuté une fois par le service « reseau-migrate » avec le rôle propriétaire, jamais par l'API.
Démonstration (LAB_ENABLED=true) : crée le profil d'accès du labo (phrases SNMPv3 venues du .env,
clé SSH générée ici et aussitôt chiffrée dans le coffre ; seule la clé PUBLIQUE est écrite pour
les équipements virtuels) et inscrit quatre équipements du labo dans l'inventaire.
"""
import asyncio
import base64
import hashlib
import os
import pathlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from .db import Base, make_engine, make_sessionmaker
from .models import AccessProfile, ComplianceRule, Device, Setting
from .sauvegardes.texte import BUILTIN_RULES
from .netguard import parse_ranges
from .vault import VaultWriter

PG_UPGRADES = [   # installations existantes : colonnes ajoutées après coup
    "ALTER TABLE access_profiles ADD COLUMN IF NOT EXISTS ssh_write_user VARCHAR(64) DEFAULT 'vigil-admin'",
    "ALTER TABLE access_profiles ADD COLUMN IF NOT EXISTS ssh_write_key_secret BYTEA",
    "ALTER TABLE access_profiles ADD COLUMN IF NOT EXISTS ssh_write_public_key TEXT DEFAULT ''",
]

PG_AUDIT_PROTECTION = [
    "REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM reseau_runtime",
    """CREATE OR REPLACE FUNCTION reseau_audit_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_log est en ajout seul'; END; $$ LANGUAGE plpgsql""",
    "DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log",
    """CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
       FOR EACH ROW EXECUTE FUNCTION reseau_audit_append_only()""",
    "DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log",
    """CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
       FOR EACH STATEMENT EXECUTE FUNCTION reseau_audit_append_only()""",
]

LAB_DEVICES = [
    # nom, adresse, type, châssis (annoncé en LLDP), site, criticité
    ("routeur-core", "10.99.0.11", "routeur", "52:54:00:99:00:11", "Siège · baie A", "critique"),
    ("sw-coeur", "10.99.0.12", "switch", "52:54:00:99:00:12", "Siège · baie A", "critique"),
    ("sw-etage-1", "10.99.0.13", "switch", "52:54:00:99:00:13", "Siège · étage 1", "normale"),
    ("sw-etage-2", "10.99.0.14", "switch", "52:54:00:99:00:14", "Siège · étage 2", "normale"),
    # sw-etage-3 (10.99.0.15) n'est PAS inscrit : il se découvre par LLDP depuis sw-coeur
]
# Clés d'hôte préparées pour TOUS les équipements virtuels (les non inscrits gardent leur empreinte à confirmer)
LAB_HOSTS = ["routeur-core", "sw-coeur", "sw-etage-1", "sw-etage-2", "sw-etage-3", "sw-ancien"]


async def migrate(engine: AsyncEngine, env: dict) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if conn.dialect.name == "postgresql":
            for stmt in PG_UPGRADES + PG_AUDIT_PROTECTION:
                await conn.execute(text(stmt))
    maker = make_sessionmaker(engine)
    async with maker() as session:
        if await session.get(Setting, "allowed_ranges") is None:
            ranges = [r for r in env.get("DEFAULT_ALLOWED_RANGES", "").split(",") if r.strip()]
            session.add(Setting(key="allowed_ranges", value={"ranges": [str(n) for n in parse_ranges(ranges)]}))
        for rid, name, kind, pattern, severity, advice in BUILTIN_RULES:
            if await session.get(ComplianceRule, rid) is None:
                session.add(ComplianceRule(id=rid, name=name, kind=kind, pattern=pattern, severity=severity, advice=advice,
                                           builtin=True))
        if await session.get(Setting, "backup") is None:
            session.add(Setting(key="backup", value={"interval_minutes": int(env.get("BACKUP_INTERVAL_MINUTES", "60")),
                                                     "revert_timer_s": int(env.get("BACKUP_REVERT_TIMER_S", "120"))}))
        if await session.get(Setting, "dhcp_servers") is None:
            servers = [x.strip() for x in env.get("RESEAU_DHCP_SERVERS", "").split(",") if x.strip()]
            session.add(Setting(key="dhcp_servers", value={"servers": servers}))
        if env.get("LAB_ENABLED", "false").lower() == "true":
            await seed_lab(session, env)
        await session.commit()


async def seed_lab(session, env: dict) -> None:
    vault = VaultWriter(env["VAULT_PUBLIC_KEY_PEM_B64"])
    keys_dir = pathlib.Path(env.get("LAB_KEYS_DIR", "/labkeys"))
    prof = (await session.execute(select(AccessProfile).where(AccessProfile.name == "Labo de démonstration"))).scalar_one_or_none()
    if prof is None:
        prof = AccessProfile(name="Labo de démonstration", snmp_user=env["LAB_SNMP_USER"], snmp_secret=b"", created_by="migrate")
        session.add(prof)
        await session.flush()
        prof.snmp_secret = vault.seal({"auth": env["LAB_SNMP_AUTH"], "priv": env["LAB_SNMP_PRIV"]}, f"profile:{prof.id}:snmp")
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()
        prof.ssh_key_secret = vault.seal({"private_key": pem}, f"profile:{prof.id}:ssh")
        prof.ssh_public_key = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                            serialization.PublicFormat.OpenSSH).decode() + " vigil-labo"
        del pem, key
    if not prof.ssh_write_key_secret:        # compte de modification du labo : clé distincte (D1)
        wkey = Ed25519PrivateKey.generate()
        wpem = wkey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                  serialization.NoEncryption()).decode()
        prof.ssh_write_key_secret = vault.seal({"private_key": wpem}, f"profile:{prof.id}:ssh-write")
        prof.ssh_write_public_key = wkey.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                                  serialization.PublicFormat.OpenSSH).decode() + " vigil-modification-labo"
        del wpem, wkey
    keys_dir.mkdir(parents=True, exist_ok=True)
    (keys_dir / "vigil.pub").write_text(prof.ssh_public_key + "\n")     # clés PUBLIQUES uniquement
    (keys_dir / "vigil-write.pub").write_text(prof.ssh_write_public_key + "\n")
    hostkeys = keys_dir / "hostkeys"
    hostkeys.mkdir(exist_ok=True)
    fps = {}
    for name in LAB_HOSTS:
        path = hostkeys / name
        if not path.exists():
            hk = Ed25519PrivateKey.generate()
            path.write_bytes(hk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                              serialization.NoEncryption()))
            path.chmod(0o600)
        priv = serialization.load_ssh_private_key(path.read_bytes(), password=None)
        blob = priv.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).split()[1]
        fps[name] = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")
    for name, ip, kind, chassis, site, crit in LAB_DEVICES:
        if (await session.execute(select(Device.id).where(Device.ip == ip))).first() is None:
            # empreinte connue d'avance : la clé d'hôte a été préparée ici (équipement « provisionné »)
            session.add(Device(name=name, ip=ip, kind=kind, chassis_id=chassis, site=site, criticality=crit,
                               profile_id=prof.id, ssh_hostkey_fp=fps[name], created_by="migrate"))


def main() -> None:
    asyncio.run(migrate(make_engine(os.environ["DATABASE_URL"]), dict(os.environ)))
    print("Migration Vigil Réseau terminée.")


if __name__ == "__main__":
    main()
