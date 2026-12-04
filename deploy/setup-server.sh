#!/usr/bin/env bash
# One-time setup of a fresh Ubuntu 24.04 droplet. Copy this folder to the server and run as root:
#   scp -r deploy root@<ip>:/root/ && ssh root@<ip> 'bash /root/deploy/setup-server.sh <hostname>'
# <hostname> is the public name Caddy gets an HTTPS certificate for, e.g. 1-2-3-4.sslip.io
set -euo pipefail
HOST="${1:?usage: setup-server.sh <hostname>}"
HERE="$(cd "$(dirname "$0")" && pwd)"

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q caddy sqlite3 ufw unattended-upgrades
dpkg-reconfigure -f noninteractive unattended-upgrades

# 512 MB swap: the $4 droplet has only 512 MB RAM.
if [ ! -f /swapfile ]; then
  fallocate -l 512M /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# Service user (no login) and directories.
id healthtracker >/dev/null 2>&1 || useradd --system --home /var/lib/healthtracker --shell /usr/sbin/nologin healthtracker
install -d -o healthtracker -g healthtracker -m 750 /var/lib/healthtracker
install -d -o root -g root -m 755 /opt/healthtracker

# Deploy user for CI: can upload a new binary and restart the service, nothing else.
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
install -d -o deploy -g deploy -m 700 /home/deploy/.ssh
touch /home/deploy/.ssh/authorized_keys
chown deploy:deploy /home/deploy/.ssh/authorized_keys
chmod 600 /home/deploy/.ssh/authorized_keys
cat > /usr/local/bin/healthtracker-install <<'EOF'
#!/usr/bin/env bash
# Installs /home/deploy/healthtracker.new as the service binary and restarts it.
set -euo pipefail
install -o root -g root -m 755 /home/deploy/healthtracker.new /opt/healthtracker/healthtracker
systemctl restart healthtracker
sleep 2
systemctl is-active --quiet healthtracker
EOF
chmod 755 /usr/local/bin/healthtracker-install
# Web UI installer: the health-tracker-app CI uploads its Flutter build as /home/deploy/web.tar.gz.
install -m 755 "$HERE/healthtracker-install-web" /usr/local/bin/healthtracker-install-web
install -d -o root -g root -m 755 /srv/healthtracker-web
cat > /etc/sudoers.d/healthtracker-deploy <<'EOF'
deploy ALL=(root) NOPASSWD: /usr/local/bin/healthtracker-install
deploy ALL=(root) NOPASSWD: /usr/local/bin/healthtracker-install-web
EOF
chmod 440 /etc/sudoers.d/healthtracker-deploy
visudo -cf /etc/sudoers.d/healthtracker-deploy

# App settings (kept on the server only).
if [ ! -f /etc/healthtracker.env ]; then
  cat > /etc/healthtracker.env <<EOF
LISTEN_ADDR=127.0.0.1:8080
DB_PATH=/var/lib/healthtracker/health.db
TRUST_PROXY=1
PUBLIC_URL=https://$HOST
EOF
  chmod 600 /etc/healthtracker.env
fi

# systemd service (started once a binary is installed).
install -m 644 "$HERE/healthtracker.service" /etc/systemd/system/healthtracker.service
systemctl daemon-reload
systemctl enable healthtracker

# HTTPS: Caddy obtains and renews the certificate. /v1 and /health go to the API; everything else is
# the Flutter web UI. Keep in sync with health-tracker-app/deploy/server/Caddyfile.
sed "s/^209-38-126-154\.sslip\.io {/$HOST {/" "$HERE/Caddyfile" > /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
systemctl reload caddy || systemctl restart caddy

# Nightly backup at 02:30 UTC.
install -m 755 "$HERE/backup.sh" /usr/local/bin/healthtracker-backup
echo '30 2 * * * root /usr/local/bin/healthtracker-backup' > /etc/cron.d/healthtracker-backup

# Host firewall (the DO cloud firewall also restricts this).
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

echo "setup done for $HOST"
