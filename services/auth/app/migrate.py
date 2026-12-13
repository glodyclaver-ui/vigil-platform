"""Création du schéma, protections du journal d'audit et données initiales.

Exécuté par le service one-shot « migrate » avec le rôle propriétaire (vigil_migrator),
jamais par l'API qui tourne avec le rôle restreint (vigil_runtime).
"""
import asyncio
import os

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from .db import Base, make_engine, make_sessionmaker
from .models import Role, RolePermission, User, UserRole
from .security.passwords import hash_password
from .security.rbac import DEFAULT_ROLES

PG_UPGRADES = [   # installations existantes : colonnes ajoutées après coup
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret BYTEA",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step INTEGER",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS preferred_method VARCHAR(12) DEFAULT 'email'",
]

PG_AUDIT_PROTECTION = [
    # Le rôle applicatif peut lire et ajouter, jamais modifier ni effacer.
    "REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM vigil_runtime",
    """CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit_log est en ajout seul'; END; $$ LANGUAGE plpgsql""",
    "DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log",
    """CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
       FOR EACH ROW EXECUTE FUNCTION audit_log_append_only()""",
    "DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log",
    """CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
       FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only()""",
]


async def migrate(engine: AsyncEngine, admin_email: str | None, admin_password: str | None) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if conn.dialect.name == "postgresql":
            for stmt in PG_UPGRADES + PG_AUDIT_PROTECTION:
                await conn.execute(text(stmt))

    maker = make_sessionmaker(engine)
    async with maker() as session:
        for name, (desc, perms) in DEFAULT_ROLES.items():
            if await session.get(Role, name) is None:
                session.add(Role(name=name, description=desc))
            await session.flush()
            existing = set((await session.execute(select(RolePermission.permission).where(RolePermission.role == name))).scalars())
            for perm in perms - existing:
                session.add(RolePermission(role=name, permission=perm))
        if admin_email and admin_password:
            email = admin_email.lower()
            if (await session.execute(select(User).where(User.email == email))).scalar_one_or_none() is None:
                user = User(email=email, display_name="Administrateur", password_hash=hash_password(admin_password))
                user.roles.append(UserRole(role="superadmin"))
                session.add(user)
        await session.commit()


def main() -> None:
    engine = make_engine(os.environ["DATABASE_URL"])
    asyncio.run(migrate(engine, os.environ.get("SEED_ADMIN_EMAIL"), os.environ.get("SEED_ADMIN_PASSWORD")))
    print("Migration terminée.")


if __name__ == "__main__":
    main()
