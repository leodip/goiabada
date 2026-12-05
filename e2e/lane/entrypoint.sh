#!/usr/bin/env bash
# Starts a lane (e2e/lane/Dockerfile): its DNS, SSH server and nginx, then its Docker engine, which
# runs in the foreground. e2e/lane.sh mounts the lane's own files at /lane, read-only: the local
# certificate authority, the lane's certificate under letsencrypt/, its SSH host key, and the keys
# allowed to sign in as root. LANE_HOSTS names the lane's four hosts.
set -euo pipefail

address="$(hostname -i | awk '{print $1}')"

# The lane's names answer with its own address, for the containers its engine runs: they reach the
# auth server and the test app at their public names, through nginx here, as on the VPS.
for host in $LANE_HOSTS; do printf '%s %s\n' "$address" "$host" >>/etc/hosts; done
dnsmasq --listen-address="$address" --bind-interfaces

# The local certificate authority beside the public ones, for the servers' and the test app's
# containers (/etc/goiabada-e2e/servers.yml and testapp.yml mount these), and for this machine.
mkdir -p /etc/goiabada-lane
cp /lane/ca.crt /etc/goiabada-lane/ca.crt
cat /etc/ssl/certs/ca-certificates.crt /lane/ca.crt >/etc/goiabada-lane/ca-bundle.crt
mkdir -p /usr/local/share/ca-certificates
cp /lane/ca.crt /usr/local/share/ca-certificates/goiabada-e2e-lanes.crt
update-ca-certificates >/dev/null 2>&1 || true

# The certificate, where Let's Encrypt keeps the VPS's: remote-prepare.sh finds it covers the four
# hosts and asks certbot for nothing.
rm -rf /etc/letsencrypt
cp -r /lane/letsencrypt /etc/letsencrypt

install -m 600 /lane/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
install -m 644 /lane/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub
install -m 600 /lane/ssh/authorized_keys /root/.ssh/authorized_keys
# OpenSSH refuses an account whose password is locked (!), even with a key.
sed -i 's/^root:!/root:*/' /etc/shadow
/usr/sbin/sshd

nginx

exec dockerd-entrypoint.sh dockerd --dns "$address"
