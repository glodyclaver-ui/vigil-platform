#!/bin/sh
# Compte de MODIFICATION (clé distincte, rangée à part dans le coffre de Vigil).
# Toute modification est provisoire : sans « configure confirm » avant la fin du minuteur,
# l'équipement revient tout seul à la configuration précédente (comme « commit confirmed »).
set -u
RUN=/etc/lab/running-config
ROLLBACK=/etc/lab/rollback-config
PENDING=/etc/lab/pending
MAX=65536

arm_timer() {   # $1 = secondes
  t="$1"; case "$t" in ''|*[!0-9]*) t=120 ;; esac
  [ "$t" -gt 900 ] && t=900
  token="$(date +%s)$$"; echo "$token" > "$PENDING"
  # processus détaché de la session SSH : il survit à la déconnexion de Vigil
  setsid sh -c "sleep $t; if [ -f '$PENDING' ] && [ \"\$(cat '$PENDING')\" = '$token' ]; then
      cp '$ROLLBACK' '$RUN'; rm -f '$PENDING'
      echo \"\$(date -u +%FT%TZ) retour automatique à la configuration précédente\" >> /etc/lab/events; fi" \
      </dev/null >/dev/null 2>&1 &
}

apply_lines() {   # lignes « X » ajoutées avant « end », lignes « no X » retirent « X »
  while IFS= read -r line; do
    line="$(printf '%s' "$line" | tr -d '\r')"
    [ -z "$line" ] && continue
    case "$line" in
      "no "*) target="${line#no }"
              grep -vxF -- "$target" "$RUN" > "$RUN.tmp" || true
              if cmp -s "$RUN" "$RUN.tmp"; then sed -i "s/^end$/$(printf '%s' "$line" | sed 's/[\/&]/\\&/g')\nend/" "$RUN.tmp"; fi
              mv "$RUN.tmp" "$RUN" ;;
      *) grep -qxF -- "$line" "$RUN" || sed -i "s/^end$/$(printf '%s' "$line" | sed 's/[\/&]/\\&/g')\nend/" "$RUN" ;;
    esac
  done
}

case "${SSH_ORIGINAL_COMMAND:-}" in
  "show running-config") cat "$RUN" ;;
  "show configuration status") [ -f "$PENDING" ] && echo "modification en attente de confirmation" || echo "configuration confirmée" ;;
  "configure replace terminal revert-timer "*)
    cp "$RUN" "$ROLLBACK"
    head -c "$MAX" > "$RUN.new"
    grep -q '^hostname ' "$RUN.new" || { rm -f "$RUN.new"; echo "% Configuration invalide (hostname absent)"; exit 1; }
    mv "$RUN.new" "$RUN"; arm_timer "${SSH_ORIGINAL_COMMAND##* }"
    echo "Configuration remplacée ; confirmation attendue." ;;
  "configure terminal revert-timer "*)
    cp "$RUN" "$ROLLBACK"
    head -c "$MAX" | apply_lines; arm_timer "${SSH_ORIGINAL_COMMAND##* }"
    echo "Lignes appliquées ; confirmation attendue." ;;
  "configure confirm")
    if [ -f "$PENDING" ]; then rm -f "$PENDING"; echo "Configuration confirmée."; else echo "% Rien à confirmer"; exit 1; fi ;;
  *) echo "% Commande non autorisée pour ce compte"; exit 1 ;;
esac
