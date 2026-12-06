#!/bin/sh
# Installs and starts the doorbell server parts. Run in this folder:
#   sudo ./install.sh
# Needs Docker with the compose plugin. Safe to run again.
set -eu
cd "$(dirname "$0")"

echo "loading images..."
gunzip -c images.tar.gz | docker load

if [ ! -f .env ]; then
    pw=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    cat > .env <<EOF
# The doorbell this desk page talks to.
DOORBELL=xx/test/doorbell-0123456789ab
# Desk logins, user:password,user2:password2
WEB_USERS=desk:$pw
EOF
    chmod 600 .env
    echo "created .env with login  desk / $pw"
fi

chmod 700 data
# The relay is behind Docker's port mapping. The kernel forgets the mapping
# of a UDP flow silent for nf_conntrack_udp_timeout_stream (120 s on many
# systems); the relay's packets after that leave from the wrong address and
# are lost: a doorbell's NAT probe asks up to 5 min, the relay holds a
# silent session 6 min. 600 s, also after a restart (the module first).
echo nf_conntrack > /etc/modules-load.d/doorbell-relay.conf
echo 'net.netfilter.nf_conntrack_udp_timeout_stream = 600' > /etc/sysctl.d/90-doorbell-relay.conf
modprobe nf_conntrack 2>/dev/null || true
sysctl -q -p /etc/sysctl.d/90-doorbell-relay.conf ||
    echo "could not set the UDP timeout: see /etc/sysctl.d/90-doorbell-relay.conf"
# Firmware updates: images and rollout files; never overwritten here.
mkdir -p fw
[ -f fw/rollout.txt ] || printf '# Firmware rollout: <setup> <version> canary|all\n' > fw/rollout.txt
[ -f fw/canary.txt ] || printf '# Canary doorbells: name or serial\n' > fw/canary.txt
[ -f fw/push.txt ] || printf '# Selective push: <doorbell name or serial> <version>\n' > fw/push.txt
docker compose up -d --remove-orphans
# The relay reads rules.txt only when it starts, and `up` does not start a
# container again whose image is unchanged: new rules would wait for the next
# restart (the test call service was refused that way, 2026-11-28). The
# issuer lives in the relay's network and goes with it; then those that talk
# to the relay. Doorbells and desks reconnect by themselves.
docker compose restart comrelay
docker compose restart issuer fwservice testcall webrelay
docker compose ps

cat <<EOF

Open the firewall for:  udp 17443 (relay), udp 17002 (enrollment), udp 123 (time),
                        tcp 443 and udp 443 (desk page)
Close (no longer used): udp 4443
Desk page:  https://<this server>   (accept the certificate once)
Login:      see WEB_USERS in .env
Logs:       docker compose logs -f
EOF
