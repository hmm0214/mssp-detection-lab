#!/usr/bin/env bash
# First-boot setup for a linked clone of TPL-UBUNTU2404.
# Gives the clone its own identity (hostname, machine-id, SSH host keys) and a static IP.
#
# Usage:  sudo bash ubuntu-clone-init.sh <hostname> <ip/cidr> <gateway> <dns[,dns2]>
# Example sudo bash ubuntu-clone-init.sh SOC-ELK01 10.20.30.10/24 10.20.30.254 1.1.1.1
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Run with sudo"; exit 1; fi
if [[ $# -ne 4 ]]; then
  sed -n '2,7p' "$0"; exit 1
fi

HOST=$1 ADDR=$2 GW=$3 DNS=$4
IFACE=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')
echo "[*] Interface: $IFACE"

# 1) Unique identity: clones share the template's machine-id and SSH keys otherwise
rm -f /etc/machine-id /var/lib/dbus/machine-id
systemd-machine-id-setup
ln -sf /etc/machine-id /var/lib/dbus/machine-id
rm -f /etc/ssh/ssh_host_*
dpkg-reconfigure -f noninteractive openssh-server

# 2) Hostname (lowercase on Linux)
LOWER=$(echo "$HOST" | tr '[:upper:]' '[:lower:]')
hostnamectl set-hostname "$LOWER"
sed -i "/127.0.1.1/d" /etc/hosts
echo "127.0.1.1 $LOWER" >> /etc/hosts

# 3) Static IP via netplan; stop cloud-init from rewriting the network config
echo "network: {config: disabled}" > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
rm -f /etc/netplan/*.yaml
DNS_YAML=$(echo "$DNS" | sed 's/,/, /g')
cat > /etc/netplan/01-static.yaml <<EOF
network:
  version: 2
  ethernets:
    $IFACE:
      dhcp4: false
      addresses: [$ADDR]
      routes:
        - to: default
          via: $GW
      nameservers:
        addresses: [$DNS_YAML]
EOF
chmod 600 /etc/netplan/01-static.yaml
netplan apply

echo "[+] Done: $LOWER  $ADDR  gw $GW  dns $DNS"
ip -4 -brief addr show "$IFACE"
ping -c2 -W2 "$GW" >/dev/null && echo "[+] gateway reachable" || echo "[!] gateway NOT reachable - check VMnet / FW02"
