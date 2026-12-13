#!/bin/bash
# HTTPS for the Hydra panel with Caddy + Let's Encrypt.
# Usage: ./setup-https.sh panel.yourdomain.com
set -e
DOMAIN="$1"
if [ -z "$DOMAIN" ]; then
  echo "Usage: $0 panel.yourdomain.com"
  exit 1
fi

# Install Caddy (official apt repo)
apt-get update
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
  | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
  | tee /etc/apt/sources.list.d/caddy-stable.list
apt-get update
apt-get install -y caddy

PANEL_PORT=$(grep -o 'PANEL_PORT=[0-9]*' /etc/systemd/system/hydra-panel.service 2>/dev/null | cut -d= -f2)
PANEL_PORT=${PANEL_PORT:-8080}
# Reverse proxy to the panel; Caddy gets the certificate automatically
cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
    reverse_proxy 127.0.0.1:$PANEL_PORT
}
EOF

systemctl reload caddy || systemctl restart caddy
echo "Done: https://$DOMAIN"
echo "Now restrict port $PANEL_PORT in the cloud firewall so the panel"
echo "is only reachable through HTTPS."
