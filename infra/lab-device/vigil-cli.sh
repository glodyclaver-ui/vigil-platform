#!/bin/sh
# Seules quelques commandes de lecture sont acceptées (compte en lecture seule).
# « shutdown management » dans la configuration = gestion coupée (pour démontrer le retour automatique)
if grep -qx "shutdown management" /etc/lab/running-config 2>/dev/null; then
  echo "% Interface de gestion désactivée"; exit 1
fi
case "${SSH_ORIGINAL_COMMAND:-}" in
  "show running-config"|"show running-config view full") cat /etc/lab/running-config ;;
  "show version") echo "$(cat /etc/lab/name) · équipement virtuel Vigil Lab" ;;
  "show lldp neighbors")
    tr ';' '\n' < /etc/lab/neighbors | awk -F'|' 'NF>4 {printf "%-10s %-20s %-12s %s\n", $1, $5, $3, $7}' ;;
  *) echo "% Commande non autorisée pour ce compte"; exit 1 ;;
esac
