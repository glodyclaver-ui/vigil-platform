#!/bin/sh
# Schéma du module Réseau, isolé du schéma "auth" :
#   reseau_runtime ne voit QUE le schéma "reseau" (ni comptes, ni mots de passe de Vigil Sécurité).
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=reseau_pw="$DB_RESEAU_PASSWORD" \
  --set=dbname="$POSTGRES_DB" <<'SQL'
CREATE ROLE reseau_runtime LOGIN PASSWORD :'reseau_pw';
GRANT CONNECT ON DATABASE :"dbname" TO reseau_runtime;

CREATE SCHEMA reseau AUTHORIZATION vigil_migrator;
GRANT USAGE ON SCHEMA reseau TO reseau_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE vigil_migrator IN SCHEMA reseau
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO reseau_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE vigil_migrator IN SCHEMA reseau
  GRANT USAGE, SELECT ON SEQUENCES TO reseau_runtime;
ALTER ROLE reseau_runtime SET search_path = reseau;
SQL
