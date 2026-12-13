#!/bin/sh
# Crée .env à partir de .env.example en remplaçant les marqueurs par des secrets aléatoires.
# Ne régénère jamais un .env existant (sinon les données chiffrées deviendraient illisibles).
set -eu
cd "$(dirname "$0")/.."

if [ -f .env ]; then
  echo ".env existe déjà : aucun secret régénéré."
  exit 0
fi

command -v openssl >/dev/null 2>&1 || { echo "openssl est requis." >&2; exit 1; }

rand_hex() { openssl rand -hex 32; }
ed25519_b64() { openssl genpkey -algorithm ed25519 2>/dev/null | base64 | tr -d '\n'; }

umask 077
VAULT_TMP="$(mktemp)"; trap 'rm -f "$VAULT_TMP"' EXIT
openssl genpkey -algorithm x25519 -out "$VAULT_TMP" 2>/dev/null

while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    *=__GENERATE_X25519_PRIVATE__) printf '%s=%s\n' "${line%%=*}" "$(base64 < "$VAULT_TMP" | tr -d '\n')" ;;
    *=__GENERATE_X25519_PUBLIC__)  printf '%s=%s\n' "${line%%=*}" "$(openssl pkey -in "$VAULT_TMP" -pubout | base64 | tr -d '\n')" ;;
    *=__GENERATE_ED25519__) printf '%s=%s\n' "${line%%=*}" "$(ed25519_b64)" ;;
    *=__GENERATE__)         printf '%s=%s\n' "${line%%=*}" "$(rand_hex)" ;;
    *)                      printf '%s\n' "$line" ;;
  esac
done < .env.example > .env

echo ".env créé (droits 600) avec des secrets aléatoires."
