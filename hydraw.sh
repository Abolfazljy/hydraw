#!/bin/bash
# HydraW management menu — run: hydraw
# Modelled on the 3X-UI management script, adapted for HydraW.
DIR="/opt/hydraw"
SVC="hydra-panel"
REPO="${HYDRAW_REPO:-Abolfazljy/hydraw}"
green='\033[0;32m'; blue='\033[0;34m'; yellow='\033[0;33m'; plain='\033[0m'

settings_file() { echo "$DIR/settings.json"; }
get_setting() {
  python3 -c "
import json,sys
try:
    print(json.load(open('$DIR/settings.json')).get(sys.argv[1],''))
except Exception:
    print('')
" "$1" 2>/dev/null
}
set_setting() {
  python3 -c "
import json,sys
p='$DIR/settings.json'
try: s=json.load(open(p))
except Exception: s={}
s[sys.argv[1]]=sys.argv[2]
json.dump(s,open(p,'w'),indent=2)
" "$1" "$2"
}
panel_port() {
  grep -o 'PANEL_PORT=[0-9]*' /etc/systemd/system/$SVC.service 2>/dev/null \
    | cut -d= -f2 || echo 8080
}
show_status() {
  if systemctl is-active --quiet $SVC; then
    echo -e "HydraW status: ${green}running${plain}  port: $(panel_port)"
  else
    echo -e "HydraW status: ${yellow}stopped${plain}"
  fi
}
view_settings() {
  IP=$(curl -4 -s ifconfig.me)
  echo "Panel URL : http://$IP:$(panel_port)/$(get_setting panel_path)"
  echo "Username  : $(get_setting admin_username)"
  echo "Domain    : $(get_setting domain)"
  show_status
}
reset_user() {
  read -rp "New username [admin]: " u; u=${u:-admin}
  read -rsp "New password: " p; echo
  set_setting admin_username "$u"
  python3 -c "
import hashlib,json
p='$DIR/settings.json'
s=json.load(open(p))
s['password_hash']=hashlib.sha256('$p'.encode()).hexdigest()
json.dump(s,open(p,'w'),indent=2)"
  systemctl restart $SVC; echo "Done. Username: $u"
}
reset_path() {
  read -rp "Secret path (empty = random): " p
  [ -z "$p" ] && p=$(head -c 12 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 16)
  set_setting panel_path "$p"; systemctl restart $SVC
  echo "Panel path: /$p/  (bookmark it!)"
}
change_port() {
  read -rp "New panel port: " p
  sed -i "s/PANEL_PORT=[0-9]*/PANEL_PORT=$p/" /etc/systemd/system/$SVC.service
  systemctl daemon-reload; systemctl restart $SVC
  echo "Panel port: $p (open it in your cloud firewall too)"
}
update_panel() {
  echo "Updating from github.com/$REPO ..."
  cd "$DIR" || exit 1
  curl -fLs "https://github.com/$REPO/releases/latest/download/hydraw.zip" -o /tmp/hydraw.zip \
    && unzip -oq /tmp/hydraw.zip \
    && cp hydraw.sh /usr/local/bin/hydraw && chmod +x /usr/local/bin/hydraw \
    && systemctl restart $SVC && echo "Updated."
}
ssl_menu() {
  read -rp "Domain (e.g. panel.example.com): " d
  [ -z "$d" ] && return
  set_setting domain "$d"
  bash "$DIR/setup-https.sh" "$d"
}
firewall_menu() {
  echo "1) Open panel + Hydra ports (ufw)"
  echo "2) Show ufw status"
  echo "3) Disable ufw"
  read -rp "Select: " c
  case $c in
    1) ufw allow 22/tcp; ufw allow "$(panel_port)"/tcp
       for p in 443 8443 53 1194 123 4500 7443 500; do ufw allow $p/udp; done
       ufw allow 80/tcp; ufw allow 443/tcp; ufw --force enable ;;
    2) ufw status numbered ;;
    3) ufw disable ;;
  esac
}
bbr_menu() {
  sysctl -w net.core.default_qdisc=fq
  sysctl -w net.ipv4.tcp_congestion_control=bbr
  grep -q tcp_congestion_control /etc/sysctl.conf || {
    echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
    echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf; }
  sysctl net.ipv4.tcp_congestion_control
}
show_menu() {
  echo -e "
╔────────────────────────────────────────────────╗
│  ${green}HydraW Panel Management Script${plain}                  │
│  ${green}0.${plain} Exit Script                               │
│────────────────────────────────────────────────│
│  ${green}1.${plain} Install / Reinstall                       │
│  ${green}2.${plain} Update                                    │
│  ${green}3.${plain} Update Menu                               │
│  ${green}4.${plain} Uninstall                                 │
│────────────────────────────────────────────────│
│  ${green}5.${plain} Reset Username & Password                 │
│  ${green}6.${plain} Reset Web Base Path                       │
│  ${green}7.${plain} Reset Settings                            │
│  ${green}8.${plain} Change Port                               │
│  ${green}9.${plain} View Current Settings                     │
│────────────────────────────────────────────────│
│  ${green}10.${plain} Start                                    │
│  ${green}11.${plain} Stop                                     │
│  ${green}12.${plain} Restart                                  │
│  ${green}13.${plain} Restart Hydra                            │
│  ${green}14.${plain} Check Status                             │
│  ${green}15.${plain} Logs                                     │
│────────────────────────────────────────────────│
│  ${green}16.${plain} Enable Autostart                         │
│  ${green}17.${plain} Disable Autostart                        │
│────────────────────────────────────────────────│
│  ${green}18.${plain} SSL Certificate (domain)                 │
│  ${green}19.${plain} IP Limit / Ban Logs                      │
│  ${green}20.${plain} Firewall Management                      │
│  ${green}21.${plain} Backup Now                               │
│  ${green}22.${plain} Enable BBR                               │
│  ${green}23.${plain} Speedtest                                │
│  ${green}24.${plain} Cloudflare SSL (behind orange cloud)     │
╚────────────────────────────────────────────────╝"
  show_status
  read -rp "Please enter your selection [0-24]: " num
  case "${num}" in
    0) exit 0 ;;
    1) bash <(curl -Ls "https://raw.githubusercontent.com/$REPO/main/install.sh") ;;
    2) update_panel ;;
    3) curl -fLs "https://raw.githubusercontent.com/$REPO/main/hydraw.sh" \
         -o /usr/local/bin/hydraw && chmod +x /usr/local/bin/hydraw \
         && echo "Menu updated." ;;
    4) read -rp "Remove HydraW? data.json stays. [y/N] " c
       [ "$c" = y ] && systemctl disable --now $SVC && echo "Removed." ;;
    5) reset_user ;;
    6) reset_path ;;
    7) cp "$DIR/settings.json" "$DIR/settings.json.bak" 2>/dev/null
       echo '{}' > "$DIR/settings.json"; systemctl restart $SVC
       echo "Settings reset (backup: settings.json.bak)" ;;
    8) change_port ;;
    9) view_settings ;;
    10) systemctl start $SVC ;;
    11) systemctl stop $SVC ;;
    12) systemctl restart $SVC ;;
    13) systemctl restart hydra 2>/dev/null || echo "hydra service not found" ;;
    14) systemctl status $SVC --no-pager ;;
    15) journalctl -u $SVC -n 50 --no-pager ;;
    16) systemctl enable $SVC ;;
    17) systemctl disable $SVC ;;
    18) ssl_menu ;;
    19) grep -i "IP limit\|banned" "$DIR/activity.log" 2>/dev/null | tail -20 \
          || journalctl -u $SVC --no-pager | grep -i "ip limit" | tail -20 ;;
    20) firewall_menu ;;
    21) cp "$DIR/data.json" "$DIR/backup-$(date +%F-%H%M).json" \
          && echo "Backup saved in $DIR" ;;
    22) bbr_menu ;;
    23) command -v speedtest >/dev/null && speedtest \
          || curl -s https://raw.githubusercontent.com/sivel/speedtest-cli/master/speedtest.py | python3 - ;;
    24) echo "What do you want to set?"
        echo "1) Panel domain"
        echo "2) Subscription link domain"
        echo "3) Both"
        read -rp "Select [1-3]: " what
        case $what in
          1) read -rp "Panel domain (e.g. panel.example.com): " d
             [ -n "$d" ] && bash "$DIR/setup-cloudflare.sh" "$d" ;;
          2) read -rp "Subscription domain (e.g. link.example.com): " sd
             cur=$(python3 -c "import json;print(json.load(open('$DIR/settings.json')).get('domain',''))" 2>/dev/null)
             if [ -z "$cur" ]; then
               read -rp "Panel domain (already set, e.g. panel.example.com): " cur
             fi
             [ -n "$sd" ] && [ -n "$cur" ] && bash "$DIR/setup-cloudflare.sh" "$cur" "$sd" ;;
          3) read -rp "Panel domain (e.g. panel.example.com): " d
             read -rp "Subscription domain (e.g. link.example.com): " sd
             [ -n "$d" ] && bash "$DIR/setup-cloudflare.sh" "$d" "$sd" ;;
          *) echo "Invalid selection" ;;
        esac ;;
    *) echo "Please enter the correct number [0-24]" ;;
  esac
}
case "$1" in
  start) systemctl start $SVC ;;
  stop) systemctl stop $SVC ;;
  restart) systemctl restart $SVC ;;
  status) show_status ;;
  settings) view_settings ;;
  update) update_panel ;;
  log) journalctl -u $SVC -n 50 --no-pager ;;
  *) show_menu ;;
esac
