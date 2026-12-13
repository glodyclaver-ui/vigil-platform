#!/bin/sh
# Rôles à moindre privilège, créés au premier démarrage de PostgreSQL :
#   vigil_migrator : propriétaire du schéma "auth", utilisé uniquement par le service "migrate"
#   vigil_runtime  : lecture/écriture des données (DML) — aucun droit sur la structure
# Le journal d'audit est en ajout seul : le rôle runtime ne peut ni le modifier ni le vider
# (droits retirés + déclencheur, voir services/auth/app/migrate.py).
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=migrator_pw="$DB_MIGRATOR_PASSWORD" \
  --set=runtime_pw="$DB_RUNTIME_PASSWORD" \
  --set=dbname="$POSTGRES_DB" <<'SQL'
CREATE ROLE vigil_migrator LOGIN PASSWORD :'migrator_pw';
CREATE ROLE vigil_runtime  LOGIN PASSWORD :'runtime_pw';

REVOKE ALL ON DATABASE :"dbname" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO vigil_migrator, vigil_runtime;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA auth AUTHORIZATION vigil_migrator;
GRANT USAGE ON SCHEMA auth TO vigil_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE vigil_migrator IN SCHEMA auth
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO vigil_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE vigil_migrator IN SCHEMA auth
  GRANT USAGE, SELECT ON SEQUENCES TO vigil_runtime;

ALTER ROLE vigil_migrator SET search_path = auth;
ALTER ROLE vigil_runtime  SET search_path = auth;
SQL
