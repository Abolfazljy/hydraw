#!/bin/bash
# HydraW behind Cloudflare: DNS-01 certificate + Caddy reverse proxy.
# The panel (HTTP) sits behind Cloudflare's orange cloud; Hydra UDP
# traffic itself cannot pass through Cloudflare and stays direct.
# Usage: ./setup-cloudflare.sh panel.example.com
# Needs a Cloudflare API token with Zone.DNS Edit permission,
# passed as CF_TOKEN env or entered interactively.
set -e
MODE="panel"
if [ "$1" = "--sub-only" ]; then
  MODE="sub"
  DOMAIN="$2"
else
  DOMAIN="$1"
fi
if [ -z "$DOMAIN" ]; then
  echo "Usage: $0 panel.example.com [link.example.com]"
  echo "   or: $0 --sub-only link.example.com"
  exit 1
fi
if [ -z "$CF_TOKEN" ]; then
  read -rsp "Cloudflare API token (Zone.DNS Edit): " CF_TOKEN
  echo
fi
export CF_Token="$CF_TOKEN"
if [ -z "$CF_ZONE_ID" ]; then
  read -rp "Cloudflare Zone ID (domain Overview page, right side): " CF_ZONE_ID
fi
export CF_Zone_ID="$CF_ZONE_ID"
# Drop stale saved Cloudflare values so acme.sh uses the ones just given
if [ -f "$HOME/.acme.sh/account.conf" ]; then
  sed -i '/SAVED_CF_/d' "$HOME/.acme.sh/account.conf"
fi

PANEL_PORT=$(grep -o 'PANEL_PORT=[0-9]*' \
  /etc/systemd/system/hydra-panel.service 2>/dev/null | cut -d= -f2)
PANEL_PORT=${PANEL_PORT:-8080}

apt-get update -qq
apt-get install -y -qq curl socat cron >/dev/null

# acme.sh + DNS-01 via Cloudflare (works with orange cloud on)
if [ ! -f "$HOME/.acme.sh/acme.sh" ]; then
  curl -s https://get.acme.sh | sh -s email=admin@"$DOMAIN" >/dev/null
fi
"$HOME/.acme.sh/acme.sh" --set-default-ca --server letsencrypt
if [ "$MODE" = "panel" ]; then
  "$HOME/.acme.sh/acme.sh" --issue --dns dns_cf -d "$DOMAIN" --force
  mkdir -p /etc/hydraw/ssl
  "$HOME/.acme.sh/acme.sh" --install-cert -d "$DOMAIN" \
    --key-file /etc/hydraw/ssl/key.pem \
    --fullchain-file /etc/hydraw/ssl/cert.pem \
    --reloadcmd "systemctl reload caddy || systemctl restart caddy || true"
fi

# Caddy with the issued certificate
if ! command -v caddy >/dev/null; then
  apt-get install -y -qq debian-keyring debian-archive-keyring \
    apt-transport-https gnupg >/dev/null
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  apt-get update -qq && apt-get install -y -qq caddy >/dev/null
fi
if [ "$MODE" = "sub" ]; then
  SUB_DOMAIN="$DOMAIN"
else
  SUB_DOMAIN="${2:-}"
fi
if [ -n "$SUB_DOMAIN" ]; then
  export CF_Token="$CF_TOKEN" CF_Zone_ID="$CF_ZONE_ID"
  "$HOME/.acme.sh/acme.sh" --issue --dns dns_cf -d "$SUB_DOMAIN" --force
  mkdir -p /etc/hydraw/ssl-sub
  "$HOME/.acme.sh/acme.sh" --install-cert -d "$SUB_DOMAIN" \
    --key-file /etc/hydraw/ssl-sub/key.pem \
    --fullchain-file /etc/hydraw/ssl-sub/cert.pem \
    --reloadcmd "systemctl reload caddy || systemctl restart caddy || true"
  if [ "$MODE" = "sub" ] && [ -f /etc/caddy/Caddyfile ]; then
    python3 - "$SUB_DOMAIN" <<'PYEOF2'
import re, sys
sub = sys.argv[1]
text = open("/etc/caddy/Caddyfile").read()
text = re.sub(r"(?m)^" + re.escape(sub) + r" \{.*?^\}\n?",
              "", text, flags=re.S)
open("/etc/caddy/Caddyfile", "w").write(text.rstrip() + "\n")
PYEOF2
    cat >> /etc/caddy/Caddyfile <<EOF
$SUB_DOMAIN {
    tls /etc/hydraw/ssl-sub/cert.pem /etc/hydraw/ssl-sub/key.pem
    @sub path /status/* /sub/* /server-status */status/* */sub/*
    handle @sub {
        reverse_proxy 127.0.0.1:$PANEL_PORT
    }
    respond "Not found" 404
}
EOF
  else
    cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
    tls /etc/hydraw/ssl/cert.pem /etc/hydraw/ssl/key.pem
    reverse_proxy 127.0.0.1:$PANEL_PORT
}
$SUB_DOMAIN {
    tls /etc/hydraw/ssl-sub/cert.pem /etc/hydraw/ssl-sub/key.pem
    @sub path /status/* /sub/* /server-status */status/* */sub/*
    handle @sub {
        reverse_proxy 127.0.0.1:$PANEL_PORT
    }
    respond "Not found" 404
}
EOF
  fi
else
  cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
    tls /etc/hydraw/ssl/cert.pem /etc/hydraw/ssl/key.pem
    reverse_proxy 127.0.0.1:$PANEL_PORT
}
EOF
fi
chown -R caddy:caddy /etc/hydraw 2>/dev/null || true
chmod 750 /etc/hydraw /etc/hydraw/ssl
chmod 640 /etc/hydraw/ssl/key.pem /etc/hydraw/ssl/cert.pem
systemctl restart caddy
echo "Done: https://$DOMAIN (behind Cloudflare)"
echo "In Cloudflare DNS keep the orange cloud ON for $DOMAIN,"
echo "SSL mode: Full (strict). Restrict panel port $PANEL_PORT"
echo "in the cloud firewall so only Cloudflare can reach it."
