#!/bin/sh
# Configure l'équipement virtuel à partir des variables d'environnement puis lance
# snmpd, sshd et le générateur de trafic.
set -eu
: "${LAB_NAME:?}" "${LAB_SNMP_USER:?}" "${LAB_SNMP_AUTH:?}" "${LAB_SNMP_PRIV:?}"
# Clé publique de Vigil : variable, ou fichier écrit par la migration (volume en lecture seule)
if [ -z "${LAB_SSH_PUBKEY:-}" ]; then
  i=0; while [ ! -s /labkeys/vigil.pub ] && [ $i -lt 120 ]; do sleep 1; i=$((i+1)); done
  LAB_SSH_PUBKEY="$(cat /labkeys/vigil.pub)"
fi
: "${LAB_SSH_PUBKEY:?clé publique de Vigil absente}"
mkdir -p /etc/lab /var/lib/net-snmp /run/sshd

# ---------- SNMPv3 : uniquement authPriv (SHA-256 + AES-128), aucune communauté v1/v2c
cat > /etc/snmp/snmpd.conf <<CONF
agentAddress udp:161
sysName ${LAB_NAME}
sysDescr ${LAB_OS:-Vigil Lab Device}
sysLocation ${LAB_LOCATION:-Labo Vigil}
sysContact reseau@vigil-demo.fr
createUser ${LAB_SNMP_USER} SHA-256 "${LAB_SNMP_AUTH}" AES "${LAB_SNMP_PRIV}"
rouser ${LAB_SNMP_USER} priv
pass_persist .1.0.8802.1.1.2 /usr/bin/python3 /usr/local/lib/lab/lldp_pp.py .1.0.8802.1.1.2
pass_persist .1.3.6.1.4.1.9.9.23 /usr/bin/python3 /usr/local/lib/lab/lldp_pp.py .1.3.6.1.4.1.9.9.23
pass_persist .1.3.6.1.2.1.17 /usr/bin/python3 /usr/local/lib/lab/lldp_pp.py .1.3.6.1.2.1.17
CONF
chmod 600 /etc/snmp/snmpd.conf

# ---------- SSH : clé uniquement, un seul compte, commandes « show » limitées
# Clé d'hôte préparée par Vigil (labo : empreinte connue d'avance, comme un équipement provisionné) ;
# à défaut, clés générées localement (il faudra alors confirmer l'empreinte dans Vigil).
if [ -s "/labkeys/hostkeys/${LAB_NAME}" ]; then
  install -m 600 "/labkeys/hostkeys/${LAB_NAME}" /etc/ssh/ssh_host_ed25519_key
  ssh-keygen -y -f /etc/ssh/ssh_host_ed25519_key > /etc/ssh/ssh_host_ed25519_key.pub
  echo "HostKey /etc/ssh/ssh_host_ed25519_key" > /etc/ssh/hostkeys.conf
else
  ssh-keygen -A >/dev/null
  : > /etc/ssh/hostkeys.conf
fi
id vigil-backup >/dev/null 2>&1 || adduser -D -s /bin/sh vigil-backup
echo 'vigil-backup:*' | chpasswd -e 2>/dev/null
install -d -m 700 -o vigil-backup -g vigil-backup /home/vigil-backup/.ssh
printf 'command="/usr/local/bin/vigil-cli.sh",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s\n' "${LAB_SSH_PUBKEY}" > /home/vigil-backup/.ssh/authorized_keys
chown vigil-backup:vigil-backup /home/vigil-backup/.ssh/authorized_keys && chmod 600 /home/vigil-backup/.ssh/authorized_keys
# compte de MODIFICATION : clé distincte (vigil-write.pub), commande imposée vigil-admin.sh
id vigil-admin >/dev/null 2>&1 || adduser -D -s /bin/sh vigil-admin
echo 'vigil-admin:*' | chpasswd -e 2>/dev/null
install -d -m 700 -o vigil-admin -g vigil-admin /home/vigil-admin/.ssh
if [ -z "${LAB_SSH_WRITE_PUBKEY:-}" ] && [ -s /labkeys/vigil-write.pub ]; then LAB_SSH_WRITE_PUBKEY="$(cat /labkeys/vigil-write.pub)"; fi
if [ -n "${LAB_SSH_WRITE_PUBKEY:-}" ]; then
  printf 'command="/usr/local/bin/vigil-admin.sh",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s\n' "${LAB_SSH_WRITE_PUBKEY}" > /home/vigil-admin/.ssh/authorized_keys
  chown vigil-admin:vigil-admin /home/vigil-admin/.ssh/authorized_keys && chmod 600 /home/vigil-admin/.ssh/authorized_keys
fi

cat > /etc/ssh/sshd_config <<CONF
Port 22
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers vigil-backup vigil-admin
X11Forwarding no
AllowTcpForwarding no
LogLevel VERBOSE
CONF
cat /etc/ssh/hostkeys.conf >> /etc/ssh/sshd_config

# ---------- configuration de l'équipement (créée une fois ; ensuite modifiable par le compte de modification)
if [ ! -s /etc/lab/running-config ]; then
  H() { printf '%s' "$1$LAB_NAME" | sha256sum | cut -c1-"$2"; }
  case "${LAB_PROFILE:-moderne}" in
    ancien)   VTY="transport input telnet ssh"; HTTP="ip http server"; EXTRA="snmp-server community public RO" ;;
    sans-dai) VTY="transport input ssh"; HTTP="no ip http server"; EXTRA="" ;;
    *)        VTY="transport input ssh"; HTTP="no ip http server"; EXTRA="" ;;
  esac
  {
    echo "! ${LAB_NAME} · ${LAB_MODEL:-modèle virtuel}"
    echo "version 17.9"
    echo "service timestamps log datetime msec"
    echo "service password-encryption"
    echo "hostname ${LAB_NAME}"
    echo "!"
    echo "enable secret 9 \$9\$$(H e 14)\$$(H f 43)"
    echo "username admin privilege 15 secret 9 \$9\$$(H a 14)\$$(H b 43)"
    echo "username vigil-backup privilege 3"
    echo "!"
    echo "ip domain name vigil.lab"
    echo "ip ssh version 2"
    echo "$HTTP"
    echo "no ip http secure-server"
    [ "${LAB_PROFILE:-moderne}" = "moderne" ] && { echo "ip dhcp snooping"; echo "ip dhcp snooping vlan 10,20"; echo "ip arp inspection vlan 10,20"; }
    [ "${LAB_PROFILE:-moderne}" = "sans-dai" ] && { echo "ip dhcp snooping"; echo "ip dhcp snooping vlan 10,20"; }
    echo "!"
    echo "ip access-list standard VIGIL-MGMT"
    echo " permit 10.99.0.10"
    echo "snmp-server group VIGIL v3 priv access VIGIL-MGMT"
    echo "snmp-server user ${LAB_SNMP_USER} VIGIL v3 auth sha256 $(H s 24) priv aes 128 $(H p 24)"
    [ -n "$EXTRA" ] && echo "$EXTRA"
    echo "ntp server 10.99.0.1"
    echo "logging host 10.99.0.10"
    echo "lldp run"
    echo "!"
    echo "interface Vlan99"
    echo " description gestion"
    echo " ip address $(hostname -i | awk '{print $1}') 255.255.255.0"
    echo "!"
    echo "line vty 0 15"
    echo " access-class VIGIL-MGMT in"
    echo " $VTY"
    echo "!"
    echo "end"
  } > /etc/lab/running-config
fi
chown vigil-admin:vigil-admin /etc/lab /etc/lab/running-config
: > /etc/lab/events; chown vigil-admin:vigil-admin /etc/lab/events
echo "${LAB_NEIGHBORS:-}" > /etc/lab/neighbors
echo "${LAB_CDP:-}" > /etc/lab/cdp
echo "${LAB_FDB:-}" > /etc/lab/fdb
echo "${LAB_CHASSIS:-52:54:00:00:00:00}" > /etc/lab/chassis
echo "${LAB_NAME}" > /etc/lab/name

/usr/sbin/snmpd -f -Lo -C -c /etc/snmp/snmpd.conf &
/usr/sbin/sshd -D -e &
python3 /usr/local/lib/lab/traffic.py &
wait
