#!/bin/bash
# HydraW one-line installer, Sanaei-style:
#   bash <(curl -Ls https://raw.githubusercontent.com/USER/hydraw/main/install.sh)
# Run as root. Downloads the latest release from GitHub, installs the
# panel as a systemd service and prints the panel address.
set -e

REPO="${HYDRAW_REPO:-Abolfazljy/hydraw}"
INSTALL_DIR="/opt/hydraw"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo -i, then run the command again."
  exit 1
fi

echo "🐍 Installing HydraW from github.com/$REPO ..."
apt-get update -qq
apt-get install -y -qq curl unzip python3 conntrack nftables >/dev/null

mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

# Download latest release zip; fall back to the main branch archive.
if ! curl -fLs "https://github.com/$REPO/releases/latest/download/hydraw.zip" -o hydraw.zip; then
  echo "No release found, downloading main branch..."
  curl -fLs "https://github.com/$REPO/archive/refs/heads/main.zip" -o hydraw.zip
fi
unzip -oq hydraw.zip
# Flatten nested folder if the zip contains one
if [ ! -f panel.py ]; then
  inner=$(find . -maxdepth 2 -name panel.py | head -1)
  if [ -n "$inner" ]; then
    cp -r "$(dirname "$inner")"/. .
  fi
fi
rm -f hydraw.zip
chmod +x install.sh setup-https.sh 2>/dev/null || true

# --- Sanaei-style install questions ---
read -rp "Customize panel port? [y/N] " ans
if [ "$ans" = "y" ] || [ "$ans" = "Y" ]; then
  read -rp "Panel port: " PANEL_PORT
else
  PANEL_PORT=$((RANDOM % 40000 + 20000))
fi
read -rp "Panel username [admin]: " PANEL_USERNAME
PANEL_USERNAME=${PANEL_USERNAME:-admin}
if [ -z "$PANEL_PASSWORD" ]; then
  read -rsp "Panel password (empty = random): " PANEL_PASSWORD
  echo
  [ -z "$PANEL_PASSWORD" ] && PANEL_PASSWORD=$(head -c 18 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 14)
fi
read -rp "Secret web base path? [y/N] " ans
PANEL_PATH=""
if [ "$ans" = "y" ] || [ "$ans" = "Y" ]; then
  PANEL_PATH=$(head -c 12 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 16)
fi
read -rp "Panel domain for HTTPS (empty = skip, e.g. panel.example.com): " PANEL_DOMAIN
SUB_DOMAIN=""
CF_ANS=""
CF_TOKEN=""
CF_ZONE_ID=""
if [ -n "$PANEL_DOMAIN" ]; then
  read -rp "Subscription domain, separate from panel (empty = same, e.g. link.example.com): " SUB_DOMAIN
  read -rp "Behind Cloudflare (orange cloud)? [y/N] " CF_ANS
  if [ "$CF_ANS" = "y" ] || [ "$CF_ANS" = "Y" ]; then
    read -rsp "Cloudflare API token (Zone.DNS Edit): " CF_TOKEN; echo
    read -rp "Cloudflare Zone ID (domain Overview page, right side): " CF_ZONE_ID
  fi
fi
read -rp "Configure firewall (ufw) for panel + Hydra ports? [y/N] " FIREWALL_ANS

python3 - "$PANEL_USERNAME" "$PANEL_PASSWORD" "$PANEL_PATH" "$PANEL_DOMAIN" "$SUB_DOMAIN" <<'PYEOF2'
import hashlib, json, sys
username, password, path, domain, sub = sys.argv[1:6]
try:
    s = json.load(open("settings.json"))
except Exception:
    s = {}
s["admin_username"] = username
s["password_hash"] = hashlib.sha256(password.encode()).hexdigest()
if path:
    s["panel_path"] = path
if domain:
    s["domain"] = domain
if sub:
    s["sub_domain"] = sub
json.dump(s, open("settings.json", "w"), indent=2)
PYEOF2


cat > /etc/systemd/system/hydra-panel.service <<EOF
[Unit]
Description=HydraW panel
After=network.target

[Service]
Environment=PANEL_PASSWORD=$PANEL_PASSWORD
Environment=PANEL_PORT=$PANEL_PORT
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/python3 $INSTALL_DIR/panel.py
Restart=always

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable hydra-panel >/dev/null
systemctl restart hydra-panel

cp hydraw.sh /usr/local/bin/hydraw 2>/dev/null && chmod +x /usr/local/bin/hydraw

if [ "$FIREWALL_ANS" = "y" ] || [ "$FIREWALL_ANS" = "Y" ]; then
  apt-get install -y -qq ufw >/dev/null
  ufw allow 22/tcp
  ufw allow "$PANEL_PORT"/tcp
  for p in 443 8443 53 1194 123 4500 7443 500; do ufw allow $p/udp; done
  ufw allow 80/tcp; ufw allow 443/tcp
  ufw --force enable
fi

if [ -n "$PANEL_DOMAIN" ]; then
  if [ "$CF_ANS" = "y" ] || [ "$CF_ANS" = "Y" ]; then
    CF_TOKEN="$CF_TOKEN" CF_ZONE_ID="$CF_ZONE_ID" \
      bash setup-cloudflare.sh "$PANEL_DOMAIN" "$SUB_DOMAIN" \
      || echo "Cloudflare HTTPS failed; run: hydraw -> 24"
  else
    bash setup-https.sh "$PANEL_DOMAIN" \
      || echo "HTTPS setup failed; run: hydraw -> 18"
  fi
fi

echo "0 * * * * root /usr/bin/python3 $INSTALL_DIR/check_caps.py >> /var/log/hydra-caps.log 2>&1" \
  > /etc/cron.d/hydra-caps

IP=$(curl -4 -s ifconfig.me)
echo ""
echo "✅ HydraW is ready"
echo "   URL      : http://$IP:$PANEL_PORT/$PANEL_PATH"
[ -n "$PANEL_DOMAIN" ] && echo "   Domain   : https://$PANEL_DOMAIN/$PANEL_PATH"
[ -n "$SUB_DOMAIN" ] && echo "   Sub link : https://$SUB_DOMAIN"
echo "   Username : $PANEL_USERNAME"
echo "   Password : $PANEL_PASSWORD"
echo "   Menu     : hydraw"
echo "   Updates: Settings -> Panel update (one click, like 3X-UI)"
