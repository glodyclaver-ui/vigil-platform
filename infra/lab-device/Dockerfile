# Équipement réseau VIRTUEL pour la démonstration (labo isolé, jamais en production).
# Il répond comme un switch ou un routeur : SNMPv3 (authPriv), SSH par clé avec
# quelques commandes « show », tables de voisins LLDP, et un peu de trafic.
FROM alpine:3.22
RUN apk add --no-cache net-snmp net-snmp-tools openssh-server python3 tini
COPY entrypoint.sh vigil-cli.sh vigil-admin.sh /usr/local/bin/
COPY lldp_pp.py traffic.py intrus.py /usr/local/lib/lab/
RUN chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/vigil-cli.sh /usr/local/bin/vigil-admin.sh
EXPOSE 161/udp 22/tcp 9/udp
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]
