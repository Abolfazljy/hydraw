#!/usr/bin/env python3
"""Hydra management panel v2 — professional, single file, stdlib only.

Runs on the Hydra server as root (calls `hydra`, `nft`, `conntrack`).
Features:
  - Password login, Persian RTL dashboard
  - Server stats: CPU, RAM, disk, uptime, load, hydra entries
  - Customers: add / edit / extend / reset usage / enable / disable / delete
  - Per-customer port sets (8 locations), profile download
  - Traffic usage from nftables counters, cap + expiry enforcement
  - Online detection: distinct source IPs per customer via conntrack
  - Traffic history chart (hourly snapshots by check_caps.py)
  - Search, status filters, activity log
Env: PANEL_PASSWORD (required), PANEL_PORT (8080), PUBLIC_IP (auto)
"""
import base64
import csv
import hashlib
import hmac
import io
import struct
import urllib.request
import html
import json
import os
import re
import secrets
import subprocess
import threading
import zipfile
import io as _io
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "data.json")
HISTORY_FILE = os.path.join(BASE_DIR, "history.json")
SETTINGS_FILE = os.path.join(BASE_DIR, "settings.json")
PANEL_VERSION = "13.55"
PROFILE_DIR = os.path.join(BASE_DIR, "profiles")
PASSWORD = os.environ.get("PANEL_PASSWORD", "")
PORT = int(os.environ.get("PANEL_PORT", "8080"))
SESSIONS = {}
LOGIN_ATTEMPTS = {}
LIVE_RATES = {}
_rate_prev = {"t": 0, "counters": {}}
LOCATIONS = ["Stockholm", "Istanbul", "Frankfurt", "Amsterdam",
             "London", "Paris", "Dubai", "US East"]
OWNER_PORTS = [443, 8443, 53, 1194, 123, 4500, 7443, 500]
DEFAULT_LOCATIONS = [{"name": n, "port": p}
                     for n, p in zip(LOCATIONS, OWNER_PORTS)]
PORT_BASE = 20000


def slugify(name):
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "loc"


def cust_entries(cust):
    if cust.get("entries"):
        return cust["entries"]
    locs = cust.get("locations") or LOCATIONS
    return [{"location": loc, "port": port}
            for loc, port in zip(locs, cust.get("ports", []))]


def counter_name(cust_id, location):
    return f"cust{cust_id}_{slugify(location)}"


_PUBLIC_IP_CACHE = ""


def public_ip():
    global _PUBLIC_IP_CACHE
    ip = os.environ.get("PUBLIC_IP", "").strip()
    if ip:
        return ip
    if _PUBLIC_IP_CACHE:
        return _PUBLIC_IP_CACHE
    try:
        out = subprocess.run(["curl", "-4", "-s", "--max-time", "5",
                              "ifconfig.me"], capture_output=True,
                             text=True, timeout=10)
        _PUBLIC_IP_CACHE = out.stdout.strip()
        return _PUBLIC_IP_CACHE
    except Exception:
        return ""


def load_json(path, default):
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return default


import threading as _threading
_SAVE_LOCK = _threading.Lock()


def save_json(path, data):
    with _SAVE_LOCK:
        tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)

def load_data():
    data = load_json(DATA_FILE, {"next_id": 1, "customers": [], "log": []})
    data.setdefault("resellers", [])
    data.setdefault("nodes", [])
    if not data.get("locations"):
        data["locations"] = [dict(x) for x in DEFAULT_LOCATIONS]
    for cust in data.get("customers", []):
        if not cust.get("entries"):
            cust["entries"] = cust_entries(cust)
    return data


def log_event(data, text):
    data.setdefault("log", []).insert(
        0, {"t": int(time.time()), "text": text})
    data["log"] = data["log"][:200]


def load_settings():
    return load_json(SETTINGS_FILE, {})


def username_ok(candidate):
    expected = load_settings().get("admin_username", "admin") or "admin"
    return hmac.compare_digest(candidate.strip(), expected)


def password_ok(candidate):
    stored = load_settings().get("password_hash", "")
    if stored:
        digest = hashlib.sha256(candidate.encode()).hexdigest()
        return hmac.compare_digest(digest, stored)
    return bool(PASSWORD) and hmac.compare_digest(candidate, PASSWORD)


SERVERLIST_URL = "https://assets.windscribe.com/serverlist/mob-v2/0/1"
_serverlist_cache = {"t": 0, "data": []}


def windscribe_locations():
    """Live Windscribe locations from their public server list (cached 1h).

    Returns [{name, country_code, pro, health}] where name is the city
    (what `hydra up --location` accepts), deduped keeping lowest load.
    """
    if time.time() - _serverlist_cache["t"] < 3600 and \
            _serverlist_cache["data"]:
        return _serverlist_cache["data"]
    def fetch(url):
        req = urllib.request.Request(
            url, headers={"User-Agent": "hydra-panel"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    try:
        payload = fetch(SERVERLIST_URL)
        # The free list omits load for Pro groups; the Pro list has
        # load for nearly all but marks everything Pro. Merge both:
        # free list decides the Pro/Free tag, Pro list supplies load.
        pro_payload = fetch(SERVERLIST_URL.replace("/0/1", "/1/1"))
    except Exception:
        return _serverlist_cache["data"]
    health_by_id = {}
    for region in pro_payload.get("data", []):
        for group in region.get("groups", []):
            if group.get("health") is not None:
                health_by_id[group.get("id")] = group["health"]
    best = {}
    for region in payload.get("data", []):
        if region.get("status") != 1:
            continue
        for group in region.get("groups", []):
            city = (group.get("city") or "").strip()
            if not city:
                continue
            entry = {"name": city,
                     "country_code": region.get("country_code", ""),
                     "region": region.get("name", ""),
                     "pro": bool(group.get("pro")),
                     "endpoint": group.get("wg_endpoint", ""),
                     "health": group.get("health") if group.get("health")
                     is not None else health_by_id.get(group.get("id"), 0)}
            if city not in best or (best[city]["pro"] and
                                    not entry["pro"]) or \
                    (best[city]["pro"] == entry["pro"] and
                     entry["health"] < best[city]["health"]):
                best[city] = entry
    result = sorted(best.values(), key=lambda x: (x["country_code"],
                                                   x["name"]))
    if result:
        _serverlist_cache.update(t=time.time(), data=result)
    return result


def telegram_notify(text, chat_id=None):
    settings = load_settings()
    token = settings.get("telegram_token") or os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat = chat_id or settings.get("telegram_chat") or os.environ.get("TELEGRAM_CHAT_ID", "")
    if not token or not chat:
        return
    try:
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=json.dumps({"chat_id": chat, "text": text}).encode(),
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
    except Exception:
        pass


def telegram_send_document(path, caption=""):
    settings = load_settings()
    token = settings.get("telegram_token") or os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat = settings.get("telegram_chat") or os.environ.get("TELEGRAM_CHAT_ID", "")
    if not token or not chat or not os.path.exists(path):
        return False
    try:
        boundary = "----hydrapanel" + secrets.token_hex(8)
        with open(path, "rb") as f:
            content = f.read()
        body = b""
        for name, value in (("chat_id", chat), ("caption", caption)):
            body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                     f'name="{name}"\r\n\r\n{value}\r\n').encode()
        body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                 f'name="document"; filename="hydra-backup.json"\r\n'
                 "Content-Type: application/json\r\n\r\n").encode()
        body += content + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendDocument",
            data=body,
            headers={"Content-Type":
                     f"multipart/form-data; boundary={boundary}"})
        urllib.request.urlopen(req, timeout=30)
        return True
    except Exception:
        return False


def totp_ok(code):
    secret = (load_settings().get("totp_secret") or os.environ.get("PANEL_TOTP_SECRET", "")).strip()
    if not secret:
        return True
    try:
        key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
        for offset in (-1, 0, 1):
            counter = int(time.time()) // 30 + offset
            digest = hmac.new(key, struct.pack(">Q", counter),
                              hashlib.sha1).digest()
            pos = digest[-1] & 0x0F
            value = (struct.unpack(">I", digest[pos:pos + 4])[0]
                     & 0x7FFFFFFF) % 1000000
            if hmac.compare_digest(f"{value:06d}", code.strip()):
                return True
    except Exception:
        return False
    return False


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return 1, str(e)


def ensure_accounting():
    run(["nft", "add", "table", "inet", "accounting"])
    run(["nft", "add", "chain", "inet", "accounting", "input",
         "{ type filter hook prerouting priority -150; }"])
    run(["nft", "add", "chain", "inet", "accounting", "output",
         "{ type filter hook postrouting priority 150; }"])


def _chain_rules():
    rc, out = run(["nft", "-j", "list", "chain", "inet", "accounting",
                   "input"])
    rules = []
    if rc != 0:
        return rules
    try:
        for item in json.loads(out).get("nftables", []):
            rule = item.get("rule")
            if rule:
                rules.append(rule)
    except Exception:
        pass
    return rules


def _rule_port(rule):
    text = json.dumps(rule)
    import re
    m = re.search(r'"dport".*?"right":\s*(\d+)', text)
    return int(m.group(1)) if m else None


def remove_port_rules(port):
    for rule in _chain_rules():
        if _rule_port(rule) == port and "handle" in rule:
            run(["nft", "delete", "rule", "inet", "accounting", "input",
                 "handle", str(rule["handle"])])


def add_counter(cust_id, location, port, rate_mbps=0):
    ensure_accounting()
    name = counter_name(cust_id, location)
    existing = [r for r in _chain_rules() if _rule_port(r) == port]
    if not existing:
        run(["nft", "add", "counter", "inet", "accounting", name])
        run(["nft", "add", "rule", "inet", "accounting", "input",
             "udp", "dport", str(port), "counter", "name", name])
    # Outbound direction: replies leave from the customer port.
    # Without this only the handshake/upload side is counted.
    out_name = name + "_out"
    rc, out = run(["nft", "-j", "list", "chain", "inet", "accounting",
                   "output"])
    if f'"sport"' not in out or str(port) not in out:
        run(["nft", "add", "counter", "inet", "accounting", out_name])
        run(["nft", "add", "rule", "inet", "accounting", "output",
             "udp", "sport", str(port), "counter", "name", out_name])
    if rate_mbps:
        kbps = int(rate_mbps * 125)  # Mbps -> KB/s approx
        run(["nft", "add", "rule", "inet", "accounting", "input",
             "udp", "dport", str(port),
             "limit", "rate", "over", f"{kbps} kbytes/second", "drop"])


def reset_counters(cust):
    for entry in cust_entries(cust):
        run(["nft", "reset", "counter", "inet", "accounting",
             counter_name(cust["id"], entry["location"])])
    cust["usage_offset"] = 0
    cust["last_counter"] = 0
    cust["alerted"] = False
    cust["alerted_usage"] = False
    cust["alerted_expiry"] = False


def cleanup_customer(cust):
    for entry in cust_entries(cust):
        remove_port_rules(entry["port"])
        run(["nft", "delete", "counter", "inet", "accounting",
             counter_name(cust["id"], entry["location"])])


def read_counters():
    rc, out = run(["nft", "-j", "list", "counters", "table", "inet",
                   "accounting"])
    result = {}
    if rc != 0:
        return result
    try:
        for item in json.loads(out).get("nftables", []):
            c = item.get("counter")
            if c:
                result[c["name"]] = c.get("bytes", 0)
    except Exception:
        pass
    return result


def current_counter(cust, counters):
    total = 0
    for e in cust_entries(cust):
        name = counter_name(cust["id"], e["location"])
        total += counters.get(name, 0) + counters.get(name + "_out", 0)
    return total


def _usage_debug(data):
    disable_flow_offload()
    ports = sorted(e["port"] for c in data["customers"]
                   for e in cust_entries(c))
    rc, ct = run(["conntrack", "-L", "-p", "udp"])
    lines = [ln for ln in ct.splitlines()
             if any(f"dport={p}" in ln or f"sport={p}" in ln
                    for p in ports)]
    _, acct = run(["sysctl", "-n", "net.netfilter.nf_conntrack_acct"])
    _, counters_out = run(["nft", "list", "counters", "table", "inet",
                           "accounting"])
    _, ruleset = run(["nft", "list", "ruleset"])
    offload = [ln.strip() for ln in ruleset.splitlines()
               if "offload" in ln or "flowtable" in ln
               or "flow add" in ln or "table " in ln
               or "chain " in ln]
    return ("customer ports: " + str(ports) +
            "\noffload rules:\n" + ("\n".join(offload) or "(none)") +
            "\ndelete attempts:\n" +
            ("\n".join(_offload_log[-5:]) or "(none)") +
            "\nnf_conntrack_acct: " + acct +
            "\n\nconntrack flows:\n" + ("\n".join(lines) or "(none)") +
            "\n\nnft counters:\n" + counters_out)


def conntrack_bytes(customers):
    """Bytes per customer from conntrack flow accounting (both ways).

    Hydra forwards with raw sockets, so nft counters only see the
    handshake; conntrack sees every forwarded packet.
    """
    run(["sysctl", "-w", "net.netfilter.nf_conntrack_acct=1"])
    port_owner = {}
    for c in customers:
        for e in cust_entries(c):
            port_owner[e["port"]] = c["id"]
    result = {c["id"]: 0 for c in customers}
    rc, out = run(["conntrack", "-L", "-p", "udp"])
    if rc != 0:
        return result
    import re
    for line in out.splitlines():
        m = re.search(r"dport=(\d+)", line)
        if not m:
            continue
        owner = port_owner.get(int(m.group(1)))
        if owner is None:
            continue
        result[owner] += sum(int(x) for x in
                             re.findall(r"bytes=(\d+)", line))
    return result


_ct_cache = {"t": 0, "data": {}}


def customer_usage(cust, counters, ct_bytes=None):
    current = current_counter(cust, counters)
    if ct_bytes is None:
        if time.time() - _ct_cache["t"] > 10:
            _ct_cache.update(t=time.time(),
                             data=conntrack_bytes([cust]))
        ct_bytes = _ct_cache["data"]
    current = max(current, ct_bytes.get(cust["id"], 0))
    return cust.get("usage_offset", 0) + current


def online_ips(customers):
    """Map customer id -> set of source IPs seen in conntrack."""
    port_owner = {}
    for c in customers:
        for e in cust_entries(c):
            port_owner[e["port"]] = c["id"]
    result = {c["id"]: set() for c in customers}
    rc, out = run(["conntrack", "-L", "-p", "udp"])
    if rc != 0:
        return result
    for line in out.splitlines():
        if "[ASSURED]" not in line:
            continue  # stale/one-way flow, not a live connection
        src = dport = None
        for token in line.split():
            if token.startswith("src=") and src is None:
                src = token[4:]
            elif token.startswith("dport=") and dport is None:
                dport = token[6:]
        if src and dport and dport.isdigit():
            owner = port_owner.get(int(dport))
            if owner is not None:
                result[owner].add(src)
    return result


def server_stats():
    stats = {}
    try:
        with open("/proc/loadavg") as f:
            stats["load"] = f.read().split()[0]
        with open("/proc/uptime") as f:
            up = int(float(f.read().split()[0]))
        stats["uptime"] = f"{up // 86400} d {up % 86400 // 3600}h"
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                mem[k] = int(v.split()[0]) * 1024
        stats["ram_used"] = mem["MemTotal"] - mem["MemAvailable"]
        stats["ram_total"] = mem["MemTotal"]
        st = os.statvfs("/")
        stats["disk_used"] = (st.f_blocks - st.f_bfree) * st.f_frsize
        stats["disk_total"] = st.f_blocks * st.f_frsize
        stats["cpus"] = os.cpu_count()
        stats["swap_used"] = mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)
        stats["swap_total"] = mem.get("SwapTotal", 0)
        stats["cpu_pct"] = min(100, round(float(stats["load"])
                                          / max(1, stats["cpus"]) * 100))
        net_in = net_out = 0
        with open("/proc/net/dev") as f:
            for line in f.readlines()[2:]:
                parts = line.split()
                if parts[0].rstrip(":") == "lo":
                    continue
                net_in += int(parts[1])
                net_out += int(parts[9])
        stats["net_in"], stats["net_out"] = net_in, net_out
    except Exception:
        pass
    rc, out = run(["hydra", "status"])
    stats["hydra"] = out if rc == 0 else "unavailable"
    rc, out = run(["hydra", "--version"])
    stats["hydra_version"] = out.splitlines()[0] if out else "-"
    rc, out = run(["conntrack", "-C"])
    stats["connections"] = out.strip() if rc == 0 else "-"
    return stats


def safe_float(value, default=0.0, lo=None, hi=None):
    try:
        n = float(value)
    except (TypeError, ValueError):
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def safe_int(value, default=0, lo=None, hi=None):
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def profile_filename(cust):
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", cust.get("name", "")).strip("-.")
    return f"{name or 'hydra'}.json"


def fmt_bytes(n):
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def filter_profile(profile, ports):
    """Keep only fronts whose entry_port belongs to this customer."""
    if not isinstance(profile, dict):
        return None
    fronts = [f for f in profile.get("fronts", [])
              if isinstance(f, dict) and f.get("entry_port") in ports]
    if not fronts:
        return None
    filtered = dict(profile)
    filtered["fronts"] = fronts
    return filtered


def export_profile(cust):
    os.makedirs(PROFILE_DIR, exist_ok=True)
    path = os.path.join(PROFILE_DIR, f"customer-{cust['id']}.json")
    rc, out = run(["hydra", "export"])
    ports = {e["port"] for e in cust_entries(cust)}
    try:
        filtered = filter_profile(json.loads(out), ports)
    except Exception:
        filtered = None
    if filtered is None:
        cust["profile"] = ""
        return None
    with open(path, "w") as f:
        f.write(json.dumps(filtered, indent=2))
    cust["profile"] = path
    return path


def create_customer(name, cap_gb, days, note="", locations=None,
                    ip_limit=0, rate_mbps=0, owner="admin", tag="",
                    telegram_chat="", auto_renew=False,
                    start_on_first=False):
    data = load_data()
    cid = data["next_id"]
    data["next_id"] += 1
    ip = public_ip()
    configured = [x["name"] for x in data["locations"]]
    locations = [l for l in (locations or configured) if l in configured]
    entries = [{"location": loc, "port": PORT_BASE + cid * 100 + i}
               for i, loc in enumerate(locations)]
    errors = []
    for entry in entries:
        rc, out = run(["hydra", "up", "--location", entry["location"],
                       "--port", str(entry["port"]), "--listen", ip])
        if rc != 0:
            errors.append(f"{entry['location']}: {out}")
        add_counter(cid, entry["location"], entry["port"], rate_mbps)
    cust = {"id": cid, "name": name, "note": note,
            "ports": [e["port"] for e in entries],
            "locations": locations, "entries": entries,
            "ip_limit": ip_limit, "rate_mbps": rate_mbps,
            "token": secrets.token_hex(12), "alerted": False,
            "owner": owner, "tag": tag, "telegram_chat": telegram_chat,
            "auto_renew": auto_renew, "duration_days": days,
            "pending_start": start_on_first,
            "cap_gb": cap_gb, "created": int(time.time()),
            "expiry": int(time.time()) + days * 86400,
            "enabled": True, "profile": ""}
    export_profile(cust)
    data["customers"].append(cust)
    log_event(data, f"Customer created: {name} (cap {cap_gb} GB, {days} days)")
    save_json(DATA_FILE, data)
    return cust, errors


def set_enabled(cust, enabled):
    ip = public_ip()
    if enabled:
        for entry in cust_entries(cust):
            run(["hydra", "up", "--location", entry["location"],
                 "--port", str(entry["port"]), "--listen", ip])
            add_counter(cust["id"], entry["location"], entry["port"],
                        cust.get("rate_mbps", 0))
    else:
        for entry in cust_entries(cust):
            run(["hydra", "down", "--entry", f"{ip}:{entry['port']}"])
    cust["enabled"] = enabled


def ban_ip(ip_addr):
    ensure_accounting()
    run(["nft", "add", "set", "inet", "accounting", "banned_ips",
         "{ type ipv4_addr; flags timeout; timeout 1h; }"])
    rules = _chain_rules()
    if not any("banned_ips" in json.dumps(r) for r in rules):
        run(["nft", "add", "rule", "inet", "accounting", "input",
             "ip", "saddr", "@banned_ips", "drop"])
    run(["nft", "add", "element", "inet", "accounting", "banned_ips",
         "{ " + ip_addr + " }"])


def sample_rates():
    counters = read_counters()
    now = time.time()
    prev_t, prev = _rate_prev["t"], _rate_prev["counters"]
    if prev_t and now > prev_t:
        for cust in load_data()["customers"]:
            delta = (current_counter(cust, counters)
                     - sum(prev.get(counter_name(cust["id"], e["location"]), 0)
                           for e in cust_entries(cust)))
            LIVE_RATES[cust["id"]] = max(0.0, delta * 8
                                         / (now - prev_t) / 1e6)
    _rate_prev.update(t=now, counters=counters)


def snapshot_customer_history():
    data = load_data()
    counters = read_counters()
    history = load_json(HISTORY_FILE, [])
    snapshot = {"t": int(time.time()),
                "total": sum(customer_usage(c, counters)
                             for c in data["customers"]),
                "per_customer": {str(c["id"]): customer_usage(c, counters)
                                 for c in data["customers"]}}
    if history and snapshot["t"] - history[-1].get("t", 0) < 3500:
        return
    history.append(snapshot)
    save_json(HISTORY_FILE, history[-24 * 30:])


_health_failures = 0


def health_check():
    """Restart Hydra if its status command keeps failing."""
    global _health_failures
    if not load_settings().get("health_monitor", True):
        return
    rc, out = run(["hydra", "status"])
    if rc == 0:
        _health_failures = 0
        return
    _health_failures += 1
    if _health_failures >= 3:
        run(["systemctl", "restart", "hydra"])
        telegram_notify("🩺 Hydra health check failed 3 times — "
                        "service restarted automatically")
        _health_failures = 0


_ip_excess_since = {}


def _ip_excess_sustained(cust, cust_ips, grace=300):
    """True only if excess IPs persist, so an IP change (mobile
    network switch) does not cut the customer off."""
    key = cust["id"]
    now = time.time()
    if len(cust_ips) <= cust.get("ip_limit", 0):
        _ip_excess_since.pop(key, None)
        return False
    since = _ip_excess_since.setdefault(key, now)
    return now - since >= grace


_offload_log = []


def disable_flow_offload():
    """Remove Hydra's flow-offload rule so traffic stays countable.

    Offloaded flows bypass nft counters and freeze conntrack byte
    accounting after the first packets.
    """
    rc, out = run(["nft", "-j", "list", "ruleset"])
    if rc != 0:
        return
    try:
        items = json.loads(out).get("nftables", [])
    except Exception:
        return
    deleted = 0
    for item in items:
        rule = item.get("rule")
        if not rule:
            continue
        if "\"flow\"" in json.dumps(rule):
            _offload_log.append("matched " + json.dumps(rule)[:200])
            rc, out = run(["nft", "delete", "rule", rule["family"],
                           rule["table"], rule["chain"], "handle",
                           str(rule["handle"])])
            deleted += 1
            _offload_log.append(f"{rule['family']} {rule['table']} "
                                f"{rule['chain']} #{rule['handle']} "
                                f"rc={rc} {out}")
    # Existing offloaded flows stay offloaded until they expire;
    # flush them so new connections take the countable path. Only
    # when a rule was actually removed, or usage accounting resets.
    if deleted:
        run(["conntrack", "-F", "-p", "udp"])


def enforce_limits():
    """Cap / expiry / IP-limit enforcement + alerts. Returns #disabled."""
    disable_flow_offload()
    data = load_data()
    counters = read_counters()
    ct_bytes = conntrack_bytes(data["customers"])
    online = online_ips(data["customers"])
    settings = load_settings()
    changed = disabled = 0
    for cust in data["customers"]:
        for entry in cust_entries(cust):
            add_counter(cust["id"], entry["location"], entry["port"])
        current = max(current_counter(cust, counters),
                      ct_bytes.get(cust["id"], 0))
        last = cust.get("last_counter", 0)
        if current < last:
            cust["usage_offset"] = cust.get("usage_offset", 0) + last
            changed += 1
        if current != last:
            cust["last_counter"] = current
            changed += 1
        if cust.get("pending_start") and online.get(cust["id"]):
            cust["pending_start"] = False
            cust["expiry"] = int(time.time()) + \
                cust.get("duration_days", 30) * 86400
            log_event(data, f"{cust['name']}: first connection, "
                            "subscription started")
            changed += 1
        used = customer_usage(cust, counters, ct_bytes)
        cap0 = cust["cap_gb"] * 1024 ** 3
        if not cust["enabled"] and not (
                cust.get("auto_renew") and not cust.get("pending_start")
                and (used >= cap0 or time.time() > cust["expiry"])):
            continue
        cap = cust["cap_gb"] * 1024 ** 3
        days_left = (cust["expiry"] - int(time.time())) // 86400
        usage_alert = (not cust.get("alerted_usage")
                       and used >= cap * settings.get("alert_pct", 80) / 100)
        expiry_alert = (not cust.get("alerted_expiry")
                        and days_left <= settings.get("expiry_days", 3))
        if usage_alert or expiry_alert:
            cust["alerted_usage"] = cust.get("alerted_usage") or usage_alert
            cust["alerted_expiry"] = (cust.get("alerted_expiry")
                                      or expiry_alert)
            msg = (f"⚠ Hydra: {cust['name']} used "
                   f"{fmt_bytes(used)} of {cust['cap_gb']} GB, "
                   f"{max(0, days_left)} days left")
            log_event(data, msg)
            telegram_notify(msg)
            if expiry_alert and cust.get("telegram_chat"):
                telegram_notify(
                    f"⏳ Your Hydra subscription ({cust['name']}) "
                    f"expires in {max(0, days_left)} days. "
                    "Contact support to renew.",
                    chat_id=cust["telegram_chat"])
            changed += 1
        trusted = set(settings.get("trusted_ips", []))
        cust_ips = online.get(cust["id"], set()) - trusted
        if cust.get("auto_renew") and not cust.get("pending_start") and \
                (used >= cap or time.time() > cust["expiry"]):
            cust["expiry"] = int(time.time()) + \
                cust.get("duration_days", 30) * 86400
            reset_counters(cust)
            if not cust["enabled"]:
                set_enabled(cust, True)
            msg = f"🔄 Hydra: {cust['name']} auto-renewed"
            log_event(data, msg)
            telegram_notify(msg)
            changed += 1
            continue
        reason = None
        if used >= cap:
            reason = "volume cap reached"
        elif time.time() > cust["expiry"] and \
                not cust.get("pending_start"):
            reason = "expired"
        elif cust.get("ip_limit") and len(cust_ips) > cust["ip_limit"] \
                and _ip_excess_sustained(cust, cust_ips):
            if settings.get("ip_limit_mode") == "ban":
                excess = sorted(cust_ips)[cust["ip_limit"]:]
                for bad_ip in excess:
                    ban_ip(bad_ip)
                msg = (f"🚫 Hydra: banned excess IPs for {cust['name']}: "
                       + ", ".join(excess))
                log_event(data, msg)
                telegram_notify(msg)
                changed += 1
                continue
            reason = (f"IP limit exceeded "
                      f"({len(cust_ips)} > {cust['ip_limit']})")
        if reason:
            set_enabled(cust, False)
            msg = f"⛔ Hydra: {cust['name']} disabled — {reason}"
            log_event(data, msg)
            telegram_notify(msg)
            changed += 1
            disabled += 1
    if changed:
        save_json(DATA_FILE, data)
    return disabled



def telegram_bot_loop():
    offset = 0
    while True:
        settings = load_settings()
        token = settings.get("telegram_token") or \
            os.environ.get("TELEGRAM_BOT_TOKEN", "")
        admin_chat = str(settings.get("telegram_chat") or
                         os.environ.get("TELEGRAM_CHAT_ID", ""))
        if not token or not admin_chat:
            time.sleep(30)
            continue
        try:
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/getUpdates"
                f"?timeout=25&offset={offset}")
            with urllib.request.urlopen(req, timeout=35) as resp:
                updates = json.loads(resp.read().decode()).get("result", [])
        except Exception:
            time.sleep(10)
            continue
        for update in updates:
            offset = update["update_id"] + 1
            message = update.get("message") or {}
            chat_id = str((message.get("chat") or {}).get("id", ""))
            text = (message.get("text") or "").strip()
            if chat_id != admin_chat or not text.startswith("/"):
                continue
            parts = text.split()
            cmd, args = parts[0].lower(), parts[1:]
            data = load_data()
            reply = None
            try:
                if cmd == "/stats":
                    counters = read_counters()
                    online = online_ips(data["customers"])
                    reply = (f"👥 Customers: {len(data['customers'])} "
                             f"({sum(1 for c in data['customers'] if c['enabled'])} active)\n"
                             f"🟢 Online: {sum(1 for v in online.values() if v)}\n"
                             f"📊 Usage: {fmt_bytes(sum(customer_usage(c, counters) for c in data['customers']))}")
                elif cmd == "/customers":
                    reply = "\n".join(
                        f"{c['id']}. {c['name']} — "
                        f"{'active' if c['enabled'] else 'disabled'}, "
                        f"{max(0, (c['expiry'] - int(time.time())) // 86400)}d left"
                        for c in data["customers"]) or "No customers"
                elif cmd == "/create" and len(args) >= 3:
                    cust, errors = create_customer(
                        args[0], int(args[1]), int(args[2]))
                    reply = (f"✅ Created {cust['name']} (id {cust['id']})"
                             if not errors else "⚠ " + "; ".join(errors))
                elif cmd in ("/extend", "/disable", "/enable") and args:
                    cust = next((c for c in data["customers"]
                                 if c["id"] == int(args[0])), None)
                    if not cust:
                        reply = "Customer not found"
                    elif cmd == "/extend":
                        cust["expiry"] += int(args[1] if len(args) > 1
                                              else 30) * 86400
                        if not cust["enabled"]:
                            set_enabled(cust, True)
                        save_json(DATA_FILE, data)
                        reply = f"✅ {cust['name']} extended"
                    else:
                        set_enabled(cust, cmd == "/enable")
                        save_json(DATA_FILE, data)
                        reply = f"✅ {cust['name']} {cmd[1:]}d"
                elif cmd in ("/start", "/help"):
                    reply = ("Commands:\n/stats\n/customers\n"
                             "/create name capGB days\n"
                             "/extend id days\n/disable id\n/enable id")
            except Exception as e:
                reply = f"Error: {e}"
            if reply:
                telegram_notify(reply)



UPDATE_FILES = ("panel.py", "spa.html", "check_caps.py")


def apply_update_zip(raw):
    """Extract panel files from an update zip, back up old, restart."""
    archive = zipfile.ZipFile(_io.BytesIO(raw))
    found = {}
    for name in archive.namelist():
        base = os.path.basename(name)
        if base in UPDATE_FILES and not name.endswith("/"):
            found[base] = archive.read(name)
    if "panel.py" not in found:
        raise ValueError("panel.py not found in zip")
    # sanity: new panel.py must compile
    compile(found["panel.py"].decode(), "panel.py", "exec")
    backup_dir = os.path.join(BASE_DIR, "backup-" +
                              time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(backup_dir, exist_ok=True)
    for base, content in found.items():
        target = os.path.join(BASE_DIR, base)
        if os.path.exists(target):
            with open(target, "rb") as f:
                with open(os.path.join(backup_dir, base), "wb") as out:
                    out.write(f.read())
        with open(target, "wb") as f:
            f.write(content)
    return sorted(found)


def restart_panel_delayed():
    def _restart():
        time.sleep(2)
        run(["systemctl", "restart", "hydra-panel"])
    threading.Thread(target=_restart, daemon=True).start()


CSS = """
*{box-sizing:border-box}body{font-family:'Plus Jakarta Sans',system-ui,-apple-system,sans-serif;
background:#050507;color:#f5f5f7;margin:0;-webkit-font-smoothing:antialiased}
a{color:#0a84ff;text-decoration:none}
.layout{display:flex;min-height:100vh}
aside{width:248px;flex-shrink:0;background:#0a0a0c;border-right:1px solid #1c1c1e;
padding:24px 16px;display:flex;flex-direction:column;gap:6px;position:sticky;top:0;height:100vh}
.logo{font-size:21px;font-weight:800;letter-spacing:-.03em;padding:4px 12px 20px}
.logo span{color:#0a84ff}
.nav-item{display:flex;align-items:center;gap:11px;padding:11px 14px;border-radius:13px;
color:#aeaeb2;cursor:pointer;font-size:14.5px;font-weight:550;transition:.15s;border:0;
background:none;width:100%;text-align:left;font-family:inherit}
.nav-item:hover{background:#141416;color:#fff}
.nav-item.active{background:#0a84ff;color:#fff}
.nav-item .ic{font-size:17px;width:22px;text-align:center}
.side-foot{margin-top:auto;background:#111113;border:1px solid #1c1c1e;border-radius:16px;
padding:14px;font-size:12.5px;color:#8e8e93}
.side-foot b{color:#f5f5f7;display:block;font-size:13px;margin-bottom:3px}
main{flex:1;padding:30px 34px;max-width:1240px;margin:0 auto;width:100%}
.page{display:none;animation:fade .25s ease}.page.show{display:block}
@keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}
h1{font-size:30px;letter-spacing:-.03em;margin:0}
.sub{color:#8e8e93;font-size:13.5px;margin-top:4px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-top:24px}
.card{background:linear-gradient(160deg,#101013,#0a0a0c);border:1px solid #1e1e21;
border-radius:22px;padding:20px;position:relative;overflow:hidden}
.card.hero{background:linear-gradient(145deg,#0066ff,#0040c8);border:0}
.card.hero .lbl,.card.hero .foot{color:#c7dbff}
.card .lbl{color:#8e8e93;font-size:13px;font-weight:550}
.card .num{font-size:34px;font-weight:800;letter-spacing:-.035em;margin:6px 0 2px}
.card .foot{color:#8e8e93;font-size:12.5px}
.card .glow{position:absolute;width:150px;height:150px;border-radius:50%;
background:rgba(0,87,255,.25);filter:blur(45px);top:-70px;left:-40px}
.panel{background:#0a0a0c;border:1px solid #1e1e21;border-radius:22px;padding:22px;margin-top:16px}
.panel h3{margin:0 0 4px;font-size:17px;letter-spacing:-.02em}
table{width:100%;border-collapse:collapse;margin-top:10px}
th{color:#8e8e93;font-weight:550;font-size:12.5px;text-align:left;padding:12px 10px;
border-bottom:1px solid #1e1e21}
td{padding:15px 10px;border-bottom:1px solid #161618;font-size:14px;vertical-align:middle}
tr:last-child td{border-bottom:0}tbody tr{transition:.12s}tbody tr:hover{background:#0e0e10}
.user{display:flex;align-items:center;gap:12px}
.avatar{width:40px;height:40px;border-radius:50%;flex-shrink:0;display:flex;align-items:center;
justify-content:center;font-weight:800;font-size:15px;color:#fff;
background:linear-gradient(145deg,#0a84ff,#7d3cff)}
.badge{padding:3px 11px;border-radius:99px;font-size:12px;font-weight:650}
.on{background:rgba(48,209,88,.14);color:#30d158}
.off{background:rgba(255,59,48,.14);color:#ff6961}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#30d158;
margin-right:5px;box-shadow:0 0 8px #30d158}
.bar{background:#1c1c1e;height:7px;border-radius:99px;margin-top:7px;min-width:130px}
.bar i{display:block;height:7px;border-radius:99px;background:linear-gradient(90deg,#0a84ff,#0a84ff)}
.bar i.hot{background:linear-gradient(90deg,#ff3b30,#ff6961)}
input,select{padding:11px 16px;border-radius:99px;border:1px solid #2c2c2e;background:#141416;
color:#f5f5f7;font-size:14px;outline:none;font-family:inherit}
input:focus,select:focus{border-color:#0a84ff;box-shadow:0 0 0 3px rgba(0,87,255,.25)}
button{padding:10px 18px;border-radius:99px;border:0;background:#0a84ff;color:#fff;
cursor:pointer;font-weight:650;font-size:13.5px;font-family:inherit;transition:.15s}
button:hover{background:#1a6bff;transform:translateY(-1px)}
.btn-ghost{background:#1c1c1e}.btn-ghost:hover{background:#2c2c2e}
.btn-danger{background:rgba(255,59,48,.15);color:#ff6961}
.btn-danger:hover{background:#ff3b30;color:#fff}
.btn-ok{background:rgba(48,209,88,.15);color:#30d158}
.btn-ok:hover{background:#30d158;color:#000}
.btn-sm{padding:7px 13px;font-size:12.5px}
.actions{display:flex;gap:6px;flex-wrap:wrap}
.toolbar{display:flex;gap:9px;flex-wrap:wrap;align-items:center}
pre{background:#050507;border:1px solid #1e1e21;padding:16px;border-radius:16px;overflow:auto;
direction:ltr;text-align:left;font-size:12px;color:#aeaeb2}
.muted{color:#8e8e93;font-size:12.5px}
.modal-bg{display:none;position:fixed;inset:0;background:rgba(0,0,0,.72);
backdrop-filter:blur(8px);z-index:50;align-items:center;justify-content:center;padding:18px}
.modal-bg.show{display:flex}
.modal{background:#101013;border:1px solid #26262a;border-radius:26px;padding:28px;
width:100%;max-width:440px;animation:fade .2s ease}
.modal h2{margin:0 0 18px;font-size:22px;letter-spacing:-.02em}
.field{margin-bottom:13px}.field label{display:block;color:#8e8e93;font-size:12.5px;
margin-bottom:6px;font-weight:550}
.field input{width:100%}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.loc-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin-top:18px}
.loc{background:#0a0a0c;border:1px solid #1e1e21;border-radius:20px;padding:19px}
.loc .flag{font-size:30px}.loc b{display:block;font-size:16px;margin:8px 0 3px}
.login-wrap{display:grid;grid-template-columns:1fr 1.15fr;gap:20px;max-width:1020px;
margin:6vh auto;padding:0 20px}
.login-form{padding:56px 34px}.login-form h2{font-size:42px;margin:0 0 10px;letter-spacing:-.035em}
.login-art{background:linear-gradient(155deg,#0066ff,#003bb5);border-radius:30px;padding:40px;
color:#fff;display:flex;flex-direction:column;justify-content:space-between;min-height:540px;
position:relative;overflow:hidden}
.login-art:after{content:'';position:absolute;width:340px;height:340px;border-radius:50%;
background:rgba(255,255,255,.13);filter:blur(60px);bottom:-130px;left:-90px}
.login-art .big{font-size:58px;font-weight:800;letter-spacing:-.045em;line-height:1.04;z-index:1}
.login-art .big span{color:rgba(255,255,255,.42)}

body:before,body:after{content:'';position:fixed;border-radius:50%;filter:blur(110px);
z-index:-1;opacity:.5;pointer-events:none}
body:before{width:560px;height:560px;background:rgba(0,87,255,.34);top:-220px;left:-140px;
animation:drift 16s ease-in-out infinite alternate}
body:after{width:460px;height:460px;background:rgba(125,60,255,.22);bottom:-200px;right:-120px;
animation:drift 20s ease-in-out infinite alternate-reverse}
@keyframes drift{from{transform:translate(0,0) scale(1)}to{transform:translate(70px,50px) scale(1.15)}}
.card,.loc,.panel{transition:transform .25s ease,border-color .25s ease,box-shadow .25s ease}
.card:hover,.loc:hover{transform:translateY(-4px);border-color:#2c4a8a;
box-shadow:0 18px 44px rgba(0,87,255,.16)}
.page.show .card,.page.show .panel,.page.show .loc{animation:rise .55s ease both}
.page.show .card:nth-child(2){animation-delay:.05s}.page.show .card:nth-child(3){animation-delay:.1s}
.page.show .card:nth-child(4){animation-delay:.15s}.page.show .card:nth-child(5){animation-delay:.2s}
.page.show .card:nth-child(6){animation-delay:.25s}
@keyframes rise{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:none}}
tbody tr{animation:rise .4s ease both}
.live{display:inline-flex;align-items:center;gap:7px;background:rgba(48,209,88,.12);
color:#30d158;padding:6px 14px;border-radius:99px;font-size:12.5px;font-weight:650}
.live i{width:8px;height:8px;border-radius:50%;background:#30d158;animation:pulse 1.6s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(48,209,88,.55)}70%{box-shadow:0 0 0 9px rgba(48,209,88,0)}100%{box-shadow:0 0 0 0 rgba(48,209,88,0)}}
.num{transition:color .3s}.num.tick{color:#0a84ff}
.bar i{transition:width 1s cubic-bezier(.22,1,.36,1)}
.logo{background:linear-gradient(90deg,#fff,#7db4ff,#fff);background-size:200% 100%;
-webkit-background-clip:text;background-clip:text;color:transparent;animation:shine 5s linear infinite}
.logo span{color:transparent}
@keyframes shine{to{background-position:-200% 0}}
.clock{color:#8e8e93;font-size:13px;font-variant-numeric:tabular-nums}
.gauge{width:118px;height:118px;border-radius:50%;margin:8px auto;display:flex;
align-items:center;justify-content:center;position:relative}
.gauge:before{content:'';position:absolute;inset:11px;border-radius:50%;background:#0a0a0c}
.gauge b{position:relative;font-size:23px}
.gauge-wrap{text-align:center}
@media(max-width:860px){aside{display:none}main{padding:20px 16px}
.login-wrap{grid-template-columns:1fr}.login-art{min-height:250px}
.login-art .big{font-size:38px}.login-form{padding:26px 8px}}
"""

JS = """
function showPage(id, el){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('show'));
  document.getElementById('page-'+id).classList.add('show');
  document.querySelectorAll('.nav-item').forEach(n=>n.classList.remove('active'));
  if(el) el.classList.add('active');
  window.scrollTo(0,0);
}
function openModal(){document.getElementById('add-modal').classList.add('show')}

function animateNum(el, target){
  const start = parseFloat(el.dataset.v || '0');
  const t0 = performance.now();
  function step(t){
    const p = Math.min(1, (t - t0) / 700);
    const v = start + (target - start) * (1 - Math.pow(1 - p, 3));
    el.textContent = Math.round(v).toLocaleString('en-US');
    if (p < 1) requestAnimationFrame(step);
  }
  el.dataset.v = target;
  requestAnimationFrame(step);
}
async function refreshStats(){
  try{
    const r = await fetch('/api/stats');
    if(!r.ok) return;
    const s = await r.json();
    const map = {'stat-customers': s.customers, 'stat-online': s.online};
    for(const [id, v] of Object.entries(map)){
      const el = document.getElementById(id);
      if(el && parseFloat(el.dataset.v || '-1') !== v){
        el.classList.add('tick'); animateNum(el, v);
        setTimeout(()=>el.classList.remove('tick'), 600);
      }
    }
    const used = document.getElementById('stat-used');
    if(used) used.textContent = s.total_used;
    const upd = document.getElementById('last-update');
    if(upd) upd.textContent = 'Last updated: ' +
      new Date().toLocaleTimeString('en-GB');
  }catch(e){}
}
setInterval(refreshStats, 5000);
setInterval(()=>{
  const c = document.getElementById('clock');
  if(c) c.textContent = new Date().toLocaleTimeString('en-GB');
}, 1000);
function liveSearch(input){
  const q = input.value.trim();
  document.querySelectorAll('#users-table tbody tr').forEach(tr=>{
    tr.style.display = tr.textContent.includes(q) ? '' : 'none';
  });
}

const PLANS = {
  shared:   {cap: 50,  days: 30, ip: 2, rate: 0,  note: 'Shared plan'},
  dedicated:{cap: 100, days: 30, ip: 3, rate: 0,  note: 'Dedicated plan'},
  premium:  {cap: 200, days: 30, ip: 5, rate: 0,  note: 'Premium plan'},
  trial:    {cap: 5,   days: 3,  ip: 1, rate: 10, note: 'Trial'},
};
function applyPlan(name){
  const p = PLANS[name]; if(!p) return;
  document.getElementById('f-cap').value = p.cap;
  document.getElementById('f-days').value = p.days;
  document.getElementById('f-ip').value = p.ip;
  document.getElementById('f-rate').value = p.rate;
  document.getElementById('f-note').value = p.note;
}
function closeModal(){document.getElementById('add-modal').classList.remove('show')}
"""

PAGE = """<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HydraW</title><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet"><style>{css}</style></head><body>{body}
<script>{js}</script></body></html>"""

FLAGS = {"Stockholm": "🇸🇪", "Istanbul": "🇹🇷", "Frankfurt": "🇩🇪",
         "Amsterdam": "🇳🇱", "London": "🇬🇧", "Paris": "🇫🇷",
         "Dubai": "🇨🇭", "US East": "🇺🇸"}


def chart_svg(history):
    if len(history) < 2:
        return ('<p class="muted">The usage chart appears after a few '
                'hours of data.</p>')
    points = history[-48:]
    peak = max(p["total"] for p in points) or 1
    coords = " ".join(
        f"{i * 700 // (len(points) - 1)},{140 - p['total'] * 125 // peak}"
        for i, p in enumerate(points))
    return (f'<svg viewBox="0 0 700 150" style="width:100%">'
            f'<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0" stop-color="#0a84ff" stop-opacity=".45"/>'
            f'<stop offset="1" stop-color="#0a84ff" stop-opacity="0"/>'
            f'</linearGradient></defs>'
            f'<polygon fill="url(#g)" points="0,150 {coords} 700,150"/>'
            f'<polyline fill="none" stroke="#0a84ff" stroke-width="2.5" '
            f'points="{coords}"/></svg>'
            f'<p class="muted">Cumulative customer usage — last '
            f'{len(points)} hours</p>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def session_user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            if part.strip().startswith("session="):
                return SESSIONS.get(part.strip()[8:])
        return None

    def is_admin(self):
        user = self.session_user()
        return bool(user and user.get("role") == "admin")

    def authed(self):
        user = self.session_user()
        if not user:
            return False
        if user.get("role") == "reseller":
            return any(r["username"] == user["username"]
                       for r in load_data().get("resellers", []))
        return True


    def api_token_ok(self):
        token = load_settings().get("api_token", "")
        if not token:
            return False
        auth = self.headers.get("Authorization", "")
        return hmac.compare_digest(auth, f"Bearer {token}")

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, body, status=200):
        data = PAGE.format(css=CSS, js=JS, body=body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, path="/"):
        secret = load_settings().get("panel_path", "").strip("/")
        if secret and path.startswith("/") and \
                not path.startswith("/" + secret):
            path = "/" + secret + path
        self.send_response(302)
        self.send_header("Location", path)
        self.end_headers()

    def _secret_path(self, path):
        secret = load_settings().get("panel_path", "").strip("/")
        if not secret:
            return path
        public = ("/sub/", "/status/", "/server-status", "/api/v1/",
                  "/manifest.json", "/sw.js")
        if path.startswith(public):
            return path
        for marker in ("/status/", "/sub/"):
            idx = path.find(marker)
            if idx > 0:
                return path[idx:]
        prefix = "/" + secret
        if path.startswith(prefix + "/") and \
                path[len(prefix):].startswith(public):
            return path[len(prefix):]
        if path == prefix:
            return "/"
        if path.startswith(prefix + "/"):
            return path[len(prefix):]
        return None

    def do_GET(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        path = self._secret_path(path)
        if path is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return
        if path == "/login":
            body = """<!doctype html><html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>HydraW — Sign in</title>
            <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
            <script src="https://cdn.tailwindcss.com"></script>
            <style>body{font-family:'Plus Jakarta Sans',system-ui,sans-serif;background:#050507}
            @keyframes drift{from{transform:translate(0,0) scale(1)}to{transform:translate(60px,40px) scale(1.15)}}
            input:focus{border-color:#0a84ff!important;box-shadow:0 0 0 3px rgba(0,87,255,.25);outline:none}</style>
            </head><body class="text-zinc-100 antialiased">
            <div class="fixed rounded-full pointer-events-none" style="width:520px;height:520px;background:rgba(0,87,255,.30);filter:blur(110px);top:-220px;right:-140px;animation:drift 16s ease-in-out infinite alternate"></div>
            <div class="relative grid md:grid-cols-2 gap-5 max-w-[1020px] mx-auto px-5" style="margin-top:6vh">
              <div class="px-2 md:px-8 py-14">
                <svg viewBox="0 0 240 240" style="width:110px;height:110px;display:block;margin-bottom:18px"><defs><linearGradient id="lg1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5ac8fa"/><stop offset="1" stop-color="#0047e0"/></linearGradient><linearGradient id="lg2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0a84ff"/><stop offset="1" stop-color="#002a80"/></linearGradient></defs><path d="M52 62 L84 30 L96 78 L76 128 L48 104 Z" fill="url(#lg2)"/><path d="M188 62 L156 30 L144 78 L164 128 L192 104 Z" fill="url(#lg2)"/><path d="M120 14 L162 58 L148 132 L120 176 L92 132 L78 58 Z" fill="url(#lg1)"/><path d="M120 14 L162 58 L120 84 L78 58 Z" fill="#a5ddff" opacity=".55"/><path d="M96 92 l16 -7 -3 12 z" fill="#04070f"/><path d="M144 92 l-16 -7 3 12 z" fill="#04070f"/><path d="M120 176 v18 M120 194 l-11 13 M120 194 l11 13" stroke="#5ac8fa" stroke-width="7" stroke-linecap="round" fill="none"/></svg><h2 class="text-[42px] font-extrabold tracking-tight">Hydra<span style="color:#5ac8fa">W</span></h2>
                <p class="text-zinc-500 text-sm mt-2 mb-8">Sign in to manage your customers.</p>
                <form method="post" action="" class="space-y-4 max-w-sm">
                  <div><label class="text-xs text-zinc-400 font-semibold">Username</label>
                  <input name="username" required placeholder="admin" autocomplete="username"
                    class="mt-1.5 w-full bg-zinc-900 border border-zinc-800 rounded-full px-5 py-3.5 text-sm"></div>
                  <div><label class="text-xs text-zinc-400 font-semibold">Password</label>
                  <input type="password" name="password" required placeholder="••••••••"
                    class="mt-1.5 w-full bg-zinc-900 border border-zinc-800 rounded-full px-5 py-3.5 text-sm"></div>
                  <div><label class="text-xs text-zinc-400 font-semibold">2FA code (if enabled)</label>
                  <input name="totp" inputmode="numeric" placeholder="123456"
                    class="mt-1.5 w-full bg-zinc-900 border border-zinc-800 rounded-full px-5 py-3.5 text-sm"></div>
                  <button class="w-full bg-[#0a84ff] hover:bg-blue-500 hover:-translate-y-px transition rounded-full py-4 font-bold text-[15px]">Sign in</button>
                </form></div>
              <div class="relative overflow-hidden rounded-[30px] p-10 text-white flex flex-col justify-between min-h-[540px]"
                style="background:linear-gradient(155deg,#0066ff,#003bb5)">
                <div class="absolute rounded-full" style="width:340px;height:340px;background:rgba(255,255,255,.13);filter:blur(60px);bottom:-130px;left:-90px"></div>
                <p class="relative">Every customer, usage stat<br>and location. One panel.</p>
                <div class="relative font-extrabold tracking-tight leading-[1.04]" style="font-size:58px">
                  <span style="color:rgba(255,255,255,.42)">https://</span><br>hydraw</div>
              </div></div></body></html>"""
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/server-status":
            data = load_data()
            online = online_ips(data["customers"])
            body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>HydraW Server Status</title>
            <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;800&display=swap" rel="stylesheet">
            <script src="https://cdn.tailwindcss.com"></script>
            <style>body{{font-family:'Plus Jakarta Sans',system-ui,sans-serif;background:#050507}}</style>
            </head><body class="text-zinc-100">
            <div class="max-w-lg mx-auto px-5" style="margin-top:10vh">
            <div class="rounded-[26px] p-8 text-white" style="background:linear-gradient(150deg,{load_settings().get('brand_color','#0066ff')},#003bb5)">
            <div class="text-blue-200 text-sm font-semibold">{html.escape(load_settings().get('brand_name','Hydra server'))}</div>
            <div class="text-4xl font-extrabold mt-1">🟢 Online</div>
            <div class="text-blue-200 text-sm mt-2">
            {sum(1 for v in online.values() if v)} customers connected now</div></div>
            <div class="bg-zinc-900 border border-zinc-800 rounded-[26px] p-6 mt-4">
            <h3 class="font-bold mb-3">Locations</h3>
            {''.join(f'<div class="flex justify-between py-2 border-b border-zinc-800 last:border-0 text-sm"><span>{html.escape(x["name"])}</span><span class="text-emerald-400 font-semibold">Available</span></div>' for x in data["locations"])}
            </div></div></body></html>"""
            raw = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(raw)
            return
        if path.startswith("/sub/") or path.startswith("/status/"):
            token = path.split("/")[2]
            data = load_data()
            cust = next((c for c in data["customers"]
                         if c.get("token") == token), None)
            if not cust:
                self.send_html("Not found", 404)
                return
            if path.startswith("/sub/"):
                export_profile(cust)
                if cust.get("profile") and os.path.exists(cust["profile"]):
                    with open(cust["profile"], "rb") as f:
                        content = f.read()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header(
                        "Content-Disposition",
                        f'attachment; filename="{profile_filename(cust)}"')
                    self.end_headers()
                    self.wfile.write(content)
                else:
                    self.send_html("Profile not ready", 404)
                return
            counters = read_counters()
            used = customer_usage(cust, counters)
            cap = cust["cap_gb"] * 1024 ** 3
            pct = min(100, used * 100 // cap) if cap else 0
            days_left = max(0, (cust["expiry"] - int(time.time())) // 86400)
            expiry_date = time.strftime(
                "%Y-%m-%d", time.localtime(cust["expiry"]))
            locs = cust.get("locations") or [x["name"] for x in
                                             data["locations"]]
            chips = "".join(
                f'<span style="background:#0b1e3a;color:#7dd3fc;'
                f'padding:5px 11px;border-radius:999px;font-size:12px;'
                f'font-weight:600">{html.escape(x)}</span>' for x in locs)
            self.send_html(f"""<div style="max-width:520px;margin:6vh auto;padding:0 18px">
            <div style="text-align:center;margin-bottom:18px"><svg viewBox="0 0 240 240" style="width:64px;height:64px"><defs><linearGradient id="sm1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5ac8fa"/><stop offset="1" stop-color="#0047e0"/></linearGradient><linearGradient id="sm2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0a84ff"/><stop offset="1" stop-color="#002a80"/></linearGradient></defs><path d="M52 62 L84 30 L96 78 L76 128 L48 104 Z" fill="url(#sm2)"/><path d="M188 62 L156 30 L144 78 L164 128 L192 104 Z" fill="url(#sm2)"/><path d="M120 14 L162 58 L148 132 L120 176 L92 132 L78 58 Z" fill="url(#sm1)"/><path d="M120 14 L162 58 L120 84 L78 58 Z" fill="#a5ddff" opacity=".55"/><path d="M96 92 l16 -7 -3 12 z" fill="#04070f"/><path d="M144 92 l-16 -7 3 12 z" fill="#04070f"/><path d="M120 176 v18 M120 194 l-11 13 M120 194 l11 13" stroke="#5ac8fa" stroke-width="7" stroke-linecap="round" fill="none"/></svg>
            <div style="font-size:26px;font-weight:800">Hydra<span style="color:#0a84ff">W</span></div>
            <div class="muted" style="font-size:13px">{html.escape(load_settings().get('brand_name','HydraW'))} subscription</div></div>
            <div class="card hero"><div class="lbl">Customer</div>
            <div class="num">{html.escape(cust['name'])}</div>
            <div class="foot">{'🟢 Active' if cust['enabled'] else '🔴 Disabled'} ·
            {days_left} days left · expires {expiry_date}</div></div>
            <div class="panel"><h3>Usage</h3>
            <b>{fmt_bytes(used)}</b> <span class="muted">of {cust['cap_gb']} GB · {pct}%</span>
            <div class="bar"><i class="{'hot' if pct > 85 else ''}" style="width:{pct}%"></i></div>
            <h3 style="margin-top:18px">Locations</h3>
            <div style="display:flex;flex-wrap:wrap;gap:7px">{chips}</div>
            <a href="/sub/{token}"><button style="width:100%;padding:14px;margin-top:20px">
            ⬇ Download Hydra profile</button></a>
            <button style="width:100%;padding:14px;margin-top:10px;background:#0b1220;border:1px solid #1e293b;color:#e5e7eb"
            onclick="navigator.clipboard.writeText(location.href);this.textContent='✅ Copied'">
            Copy subscription link</button>
            <p class="muted" style="font-size:13px;margin-top:16px">
            Import the downloaded profile file in the Windscribe app
            (Settings → Connection → Hydra), then connect.</p>
            <p class="muted" style="font-size:11px;text-align:center;margin-top:22px">
            HydraW by <a href="https://github.com/Abolfazljy/hydraw">Abolfazljy</a> ·
            <a href="https://t.me/Ab0lfazlj">@Ab0lfazlj</a></p>
            </div></div>""")
            return
        if path == "/api/v1/customers":
            if not self.api_token_ok():
                self.send_json({"error": "unauthorized"}, 401)
                return
            data = load_data()
            counters = read_counters()
            self.send_json([{"id": c["id"], "name": c["name"],
                             "enabled": c["enabled"],
                             "cap_gb": c["cap_gb"],
                             "used": customer_usage(c, counters),
                             "expiry": c["expiry"],
                             "token": c.get("token", "")}
                            for c in data["customers"]])
            return
        if path == "/manifest.json":
            self.send_json({"name": "HydraW", "short_name": "Hydra",
                            "start_url": "/", "display": "standalone",
                            "background_color": "#050507",
                            "theme_color": "#0a84ff",
                            "icons": [{"src": "data:image/svg+xml,"
                                       "<svg xmlns='http://www.w3.org/2000/svg' "
                                       "viewBox='0 0 100 100'><text y='.9em' "
                                       "font-size='90'>🐍</text></svg>",
                                       "sizes": "any",
                                       "type": "image/svg+xml"}]})
            return
        if path == "/sw.js":
            body = b"self.addEventListener('fetch',e=>{});"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(body)
            return
        if not self.authed():
            self.redirect("/login")
            return
        if path in ("/export.csv", "/backup.json") and not self.is_admin():
            self.send_html("Admin only", 403)
            return
        if path == "/export.csv":
            data = load_data()
            counters = read_counters()
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "name", "note", "enabled", "cap_gb",
                             "used_bytes", "expiry", "locations"])
            for c in data["customers"]:
                writer.writerow([c["id"], c["name"], c.get("note", ""),
                                 c["enabled"], c["cap_gb"],
                                 customer_usage(c, counters),
                                 time.strftime("%Y-%m-%d",
                                               time.localtime(c["expiry"])),
                                 "|".join(c.get("locations") or LOCATIONS)])
            body = buf.getvalue().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition",
                             'attachment; filename="customers.csv"')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/backup.json":
            body = json.dumps(load_data(), indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition",
                             'attachment; filename="hydra-backup.json"')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/logout":
            user_cookie = self.headers.get("Cookie", "")
            for part in user_cookie.split(";"):
                if part.strip().startswith("session="):
                    SESSIONS.pop(part.strip()[8:], None)
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", "session=; Max-Age=0; Path=/")
            self.end_headers()
            return
        if path.startswith("/profile/"):
            cid = int(path.split("/")[2]) if path.split("/")[2].isdigit() else -1
            cust = next((c for c in load_data()["customers"]
                         if c["id"] == cid), None)
            if cust and not self.is_admin() and \
                    cust.get("owner", "admin") != \
                    (self.session_user() or {}).get("username"):
                cust = None
            if cust:
                export_profile(cust)
            if cust and cust.get("profile") and os.path.exists(cust["profile"]):
                with open(cust["profile"], "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{profile_filename(cust)}"')
                self.end_headers()
                self.wfile.write(content)
                return
            self.send_html("Profile not found", 404)
            return
        if path == "/debug-usage":
            user = self.session_user() or {}
            if user.get("role") != "admin":
                self.send_html("Admin only", 403)
                return
            data = load_data()
            ports = sorted(e["port"] for c in data["customers"]
                           for e in cust_entries(c))
            rc, ct = run(["conntrack", "-L", "-p", "udp"])
            lines = [ln for ln in ct.splitlines()
                     if any(f"dport={p}" in ln or f"sport={p}" in ln
                            for p in ports)]
            _, acct = run(["sysctl", "-n",
                           "net.netfilter.nf_conntrack_acct"])
            _, counters_out = run(["nft", "list", "counters", "table",
                                   "inet", "accounting"])
            body = ("<pre>customer ports: " + str(ports) +
                    "\nnf_conntrack_acct: " + acct +
                    "\n\nconntrack flows:\n" +
                    html.escape("\n".join(lines) or "(none)") +
                    "\n\nnft counters:\n" +
                    html.escape(counters_out) + "</pre>")
            self.send_html(body)
            return
        if path == "/api/stats":
            data = load_data()
            counters = read_counters()
            online = online_ips(data["customers"])
            payload = {
                "customers": len(data["customers"]),
                "active": sum(1 for c in data["customers"] if c["enabled"]),
                "online": sum(1 for v in online.values() if v),
                "total_used": fmt_bytes(sum(
                    customer_usage(c, counters) for c in data["customers"])),
            }
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/windscribe-locations":
            body = json.dumps(windscribe_locations()).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/ping-online":
            import re as _re
            from concurrent.futures import ThreadPoolExecutor
            locs = windscribe_locations()
            def _ping(x):
                host = x.get("endpoint", "")
                if not host:
                    return x["name"], None
                rc, out = run(["ping", "-c", "1", "-W", "1", host])
                m = _re.search(r"time[=<]([\d.]+) ms", out)
                return x["name"], (round(float(m.group(1)))
                                    if m else None)
            with ThreadPoolExecutor(max_workers=32) as pool:
                result = dict(pool.map(_ping, locs))
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/ping-locations":
            online_locs = {x["name"]: x for x in windscribe_locations()}
            result = {}
            for cfg in load_data()["locations"]:
                info = online_locs.get(cfg["name"], {})
                host = info.get("endpoint", "")
                ms = None
                if host:
                    rc, out = run(["ping", "-c", "1", "-W", "2", host])
                    import re as _re
                    m = _re.search(r"time[=<]([\d.]+) ms", out)
                    if m:
                        ms = round(float(m.group(1)))
                result[cfg["name"]] = ms
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/data":
            data = load_data()
            counters = read_counters()
            online = online_ips(data["customers"])
            user = self.session_user() or {}
            visible = data["customers"] if user.get("role") == "admin" \
                else [c for c in data["customers"]
                      if c.get("owner", "admin") == user.get("username")]
            customers = []
            for cust in visible:
                entry = dict(cust)
                entry["used"] = customer_usage(cust, counters)
                entry["online_ips"] = sorted(online.get(cust["id"], set()))
                entry["rate_mbps_now"] = round(
                    LIVE_RATES.get(cust["id"], 0.0), 2)
                entry.pop("profile", None)
                customers.append(entry)
            inbounds = []
            for cfg in data["locations"]:
                loc = cfg["name"]
                clients = [c for c in data["customers"]
                           if loc in [e["location"]
                                      for e in cust_entries(c)]]
                inbounds.append({
                    "location": loc, "port": cfg.get("port", 0),
                    "clients": len(clients),
                    "online": sum(1 for c in clients
                                  if online.get(c["id"])),
                    "traffic": sum(counters.get(
                        counter_name(c["id"], loc), 0) for c in clients),
                })
            payload = {
                "ip": public_ip(), "version": PANEL_VERSION,
                "locations": [x["name"] for x in data["locations"]],
                 "location_configs": [
                    {**x, "cc": x.get("cc") or next(
                        (y["country_code"] for y in
                         windscribe_locations()
                         if y["name"] == x["name"]), "")}
                    for x in data["locations"]],
                "customers": customers,
                "usage_debug": _usage_debug(data) if self.is_admin()
                else "",
                "inbounds": inbounds, "stats": server_stats(),
                "history": load_json(HISTORY_FILE, []),
                "log": data.get("log", []),
                "tickets": (load_json(os.path.join(
                    BASE_DIR, "tickets.json"), [])
                    if self.is_admin() else []),
                "settings": {k: v for k, v in load_settings().items()
                             if k != "password_hash"}
                if self.is_admin() else {},
                "user": self.session_user(),
                "nodes": [{"name": n["name"], "url": n["url"]}
                          for n in data.get("nodes", [])]
                if self.is_admin() else [],
                "resellers": [{k: v for k, v in r.items()
                               if k != "password_hash"}
                              for r in data.get("resellers", [])]
                if self.is_admin() else [],
            }
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.dashboard(query)

    def dashboard(self, query):
        spa_path = os.path.join(BASE_DIR, "spa.html")
        with open(spa_path, "rb") as f:
            body = f.read()
        secret = load_settings().get("panel_path", "").strip("/")
        if secret:
            text = body.decode()
            for route in ("/api/", "/add", "/edit", "/customer-edit", "/toggle", "/delete",
                          "/extend", "/reset", "/bulk", "/settings",
                          "/locations/", "/resellers/", "/nodes/",
                          "/profile/", "/export.csv", "/backup.json",
                          "/logout", "/test-telegram", "/restart-hydra",
                          "/restore", "/sub/", "/status/", "/update/"):
                text = text.replace(f"'{route}", f"'/{secret}{route}")
                text = text.replace(f'"{route}', f'"/{secret}{route}')
                text = text.replace(f"`{route}", f"`/{secret}{route}")
                text = text.replace(f'href="{route}', f'href="/{secret}{route}')
            body = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def _multipart_file(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        content_type = self.headers.get("Content-Type", "")
        boundary = content_type.split("boundary=")[-1].strip().encode()
        for part in raw.split(b"--" + boundary):
            if b'filename="' in part:
                return part.split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
        raise ValueError("No file in upload")

    def do_POST(self):
        path = self._secret_path(urlparse(self.path).path)
        if path is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return
        if path == "/update/upload":
            form = {}
        else:
            length = int(self.headers.get("Content-Length", 0))
            form = parse_qs(self.rfile.read(length).decode(),
                             keep_blank_values=True)
        get = lambda k: form.get(k, [""])[0]
        if path == "/tickets/delete":
            if not self.is_admin():
                self.send_json({"error": "admin only"}, 403)
                return
            tickets_path = os.path.join(BASE_DIR, "tickets.json")
            tickets = load_json(tickets_path, [])
            idx = safe_int(get("index"), -1, -1, 100000)
            if 0 <= idx < len(tickets):
                tickets.pop(idx)
                save_json(tickets_path, tickets)
            self.send_json({"ok": True})
            return
        if path == "/report-bug":
            user = self.session_user() or {}
            ticket = {"t": int(time.time()),
                      "from": get("name")[:80] or
                      user.get("username", "guest"),
                      "area": get("area")[:40],
                      "message": get("message")[:1500]}
            if not ticket["message"]:
                self.send_json({"error": "empty"}, 400)
                return
            tickets_path = os.path.join(BASE_DIR, "tickets.json")
            try:
                tickets = json.load(open(tickets_path))
            except Exception:
                tickets = []
            tickets.append(ticket)
            save_json(tickets_path, tickets[-200:])
            telegram_notify(
                f"🐞 HydraW bug report\nFrom: {ticket['from']}\n"
                f"Area: {ticket['area']}\n{ticket['message']}")
            log_event(f"Bug report from {ticket['from']}: "
                      f"{ticket['area']}")
            self.send_json({"ok": True})
            return
        if path.startswith("/api/v1/"):
            if not self.api_token_ok():
                self.send_json({"error": "unauthorized"}, 401)
                return
            if path == "/api/v1/customers":
                configured = [x["name"] for x in load_data()["locations"]]
                locations = [l for l in form.get("locations", [])
                             if l in configured] or None
                cust, errors = create_customer(
                    get("name") or "Customer",
                    safe_float(get("cap_gb"), 50, 0.01, 100000), safe_int(get("days"), 30, 1, 3650),
                    get("note"), locations,
                    safe_int(get("ip_limit"), 0, 0, 10000), safe_int(get("rate_mbps"), 0, 0, 10000),
                    "api", get("tag").strip(), get("telegram_chat").strip(),
                    get("auto_renew") == "1", get("start_on_first") == "1")
                profile = ""
                if cust.get("profile") and os.path.exists(cust["profile"]):
                    profile = open(cust["profile"]).read()
                self.send_json({"id": cust["id"], "token": cust["token"],
                                "expiry": cust["expiry"],
                                "errors": errors,
                                "profile": profile},
                               201 if not errors else 500)
                return
            data = load_data()
            cust = next((c for c in data["customers"]
                         if c["id"] == safe_int(get("id"), 0)), None)
            if not cust:
                self.send_json({"error": "not found"}, 404)
                return
            if path == "/api/v1/extend":
                cust["expiry"] += safe_int(get("days"), 30, 1, 3650) * 86400
                if not cust["enabled"]:
                    set_enabled(cust, True)
            elif path == "/api/v1/disable":
                set_enabled(cust, False)
            elif path == "/api/v1/enable":
                set_enabled(cust, True)
            elif path == "/api/v1/delete":
                set_enabled(cust, False)
                cleanup_customer(cust)
                data["customers"].remove(cust)
            save_json(DATA_FILE, data)
            self.send_json({"ok": True, "id": cust["id"]})
            return
        if path == "/login":
            ip_addr = self.client_address[0]
            attempt = LOGIN_ATTEMPTS.get(ip_addr, {"count": 0, "until": 0})
            if time.time() < attempt["until"]:
                self.send_html("Too many failed attempts. "
                               "Try again in 15 minutes.", 429)
                return
            username = get("username").strip()
            role = None
            if username_ok(username) and password_ok(get("password")) \
                    and totp_ok(get("totp")):
                role = "admin"
            else:
                for reseller in load_data().get("resellers", []):
                    digest = hashlib.sha256(
                        get("password").encode()).hexdigest()
                    if username == reseller["username"] and \
                            hmac.compare_digest(
                                digest, reseller["password_hash"]):
                        role = "reseller"
                        break
            if role:
                LOGIN_ATTEMPTS.pop(ip_addr, None)
                token = secrets.token_hex(16)
                SESSIONS[token] = {"username": username, "role": role}
                telegram_notify(f"🔐 HydraW login: {username} "
                                f"({role}) from {ip_addr}")
                secret = load_settings().get("panel_path", "").strip("/")
                self.send_response(302)
                self.send_header("Location",
                                 "/" + secret + "/" if secret else "/")
                self.send_header(
                    "Set-Cookie",
                    f"session={token}; HttpOnly; SameSite=Lax; Path=/")
                self.end_headers()
            else:
                attempt["count"] += 1
                if attempt["count"] >= 5:
                    attempt["until"] = time.time() + 900
                    attempt["count"] = 0
                    telegram_notify(f"🚨 HydraW: IP {ip_addr} locked "
                                    "for 15 minutes after 5 failed logins")
                LOGIN_ATTEMPTS[ip_addr] = attempt
                self.send_html("Wrong username or password", 403)
            return
        if not self.authed():
            self.redirect("/login")
            return
        if path == "/add":
            configured = [x["name"] for x in load_data()["locations"]]
            locations = [l for l in form.get("locations", [])
                         if l in configured]
            if not locations:
                self.send_html("Select at least one location", 400)
                return
            count = safe_int(get("count"), 1, 1, 50)
            user = self.session_user() or {}
            owner = user.get("username", "admin")
            if user.get("role") == "reseller":
                data0 = load_data()
                reseller = next((r for r in data0["resellers"]
                                 if r["username"] == owner), {})
                mine = [c for c in data0["customers"]
                        if c.get("owner") == owner]
                if len(mine) + count > reseller.get("quota_customers", 0):
                    self.send_html("Reseller customer quota exceeded", 403)
                    return
                total_cap = sum(c["cap_gb"] for c in mine) + \
                    count * safe_float(get("cap_gb"), 50, 0.01, 100000)
                if total_cap > reseller.get("quota_gb", 0):
                    self.send_html("Reseller volume quota exceeded", 403)
                    return
            errors = []
            node_name = get("node")
            if node_name and node_name != "local" and not self.is_admin():
                self.send_html("Admin only", 403)
                return
            if node_name and node_name != "local":
                node = next((n for n in load_data().get("nodes", [])
                             if n["name"] == node_name), None)
                if not node:
                    self.send_html("Node not found", 404)
                    return
                payload = {k: get(k) for k in
                           ("name", "cap_gb", "days", "note", "ip_limit",
                            "rate_mbps", "tag", "telegram_chat",
                            "auto_renew", "start_on_first")}
                payload["locations"] = locations or []
                try:
                    req = urllib.request.Request(
                        node["url"].rstrip("/") + "/api/v1/customers",
                        data=urlencode(
                            payload, doseq=True).encode(),
                        headers={"Authorization":
                                 f"Bearer {node['token']}"})
                    with urllib.request.urlopen(req, timeout=60) as resp:
                        result = json.loads(resp.read().decode())
                    data = load_data()
                    log_event(data, f"Customer created on node "
                                    f"{node_name}: {get('name')} "
                                    f"(id {result.get('id')})")
                    save_json(DATA_FILE, data)
                    self.redirect("/")
                except Exception as e:
                    self.send_html(f"Node error: {e}", 502)
                return
            for i in range(count):
                name = get("name") if count == 1 else f"{get('name')} {i + 1}"
                cust, errs = create_customer(
                    name, safe_float(get("cap_gb"), 50, 0.01, 100000),
                    safe_int(get("days"), 30, 1, 3650), get("note"), locations,
                    safe_int(get("ip_limit"), 0, 0, 10000), safe_int(get("rate_mbps"), 0, 0, 10000),
                    owner, get("tag").strip(),
                    get("telegram_chat").strip(),
                    get("auto_renew") == "1",
                    get("start_on_first") == "1")
                errors += errs
            if errors:
                self.send_html("Hydra errors: " + "; ".join(errors), 500)
                return
            self.redirect("/")
            return
        if path in ("/update/upload", "/update/from-url",
                    "/update/check") and not self.is_admin():
            self.send_html("Admin only", 403)
            return
        if path == "/update/upload":
            try:
                raw = self._multipart_file()
                updated = apply_update_zip(raw)
                data = load_data()
                log_event(data, "Panel updated via upload: "
                                + ", ".join(updated))
                save_json(DATA_FILE, data)
                telegram_notify("⬆ HydraW updated, restarting…")
                self.send_json({"ok": True, "updated": updated,
                                "restarting": True})
                restart_panel_delayed()
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 400)
            return
        if path in ("/update/check", "/update/from-url"):
            url = (load_settings().get("update_url", "").strip() or
                   "https://raw.githubusercontent.com/Abolfazljy/hydraw/main/version.json")
            if not url:
                self.send_json({"ok": False,
                                "error": "Set update URL in Settings first"},
                               400)
                return
            try:
                bust = url + ("&" if "?" in url else "?") + \
                    "t=" + str(int(time.time()))
                req = urllib.request.Request(
                    bust, headers={"User-Agent": "hydra-panel",
                                   "Cache-Control": "no-cache"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    info = json.loads(resp.read().decode())
                # GitHub raw CDN lags; the releases API is immediate.
                try:
                    api = urllib.request.Request(
                        "https://api.github.com/repos/Abolfazljy/"
                        "hydraw/releases/latest",
                        headers={"User-Agent": "hydra-panel"})
                    with urllib.request.urlopen(api, timeout=15) as r:
                        rel = json.loads(r.read().decode())
                    tag = (rel.get("tag_name") or "").lstrip("v")
                    if tag:
                        info = {"version": tag,
                                "zip_url": "https://github.com/"
                                "Abolfazljy/hydraw/releases/download/"
                                f"v{tag}/hydraw.zip"}
                except Exception:
                    pass
                if path == "/update/check":
                    self.send_json({"ok": True,
                                    "current": PANEL_VERSION,
                                    "latest": info.get("version"),
                                    "available": info.get("version")
                                    != PANEL_VERSION})
                    return
                zip_url = info.get("zip_url", "")
                req = urllib.request.Request(
                    zip_url, headers={"User-Agent": "hydra-panel"})
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                updated = apply_update_zip(raw)
                telegram_notify(f"⬆ HydraW updated to "
                                f"{info.get('version')}, restarting…")
                self.send_json({"ok": True, "updated": updated,
                                "version": info.get("version"),
                                "restarting": True})
                restart_panel_delayed()
            except Exception as e:
                self.send_json({"ok": False, "error": str(e)}, 400)
            return
        if path in ("/settings", "/test-telegram", "/restart-hydra",
                    "/restore") and not self.is_admin():
            self.send_html("Admin only", 403)
            return
        if path == "/settings":
            settings = load_settings()
            for key in ("telegram_token", "telegram_chat", "totp_secret"):
                if key in form:
                    settings[key] = get(key)
            if get("alert_pct"):
                settings["alert_pct"] = safe_int(get("alert_pct"), 80, 1, 100)
            if get("expiry_days") != "":
                settings["expiry_days"] = safe_int(get("expiry_days"), 3, 0, 365)
            for key in ("brand_name", "brand_color", "panel_path",
                        "api_token", "ip_limit_mode", "update_url",
                        "sub_domain"):
                if key in form:
                    settings[key] = get(key).strip().strip("/")
            if "trusted_ips" in form:
                settings["trusted_ips"] = [
                    x.strip() for x in get("trusted_ips").replace(
                        ",", " ").split() if x.strip()]
            if "health_monitor" in form:
                settings["health_monitor"] = get("health_monitor") == "1"
            if "daily_backup" in form:
                settings["daily_backup"] = get("daily_backup") == "1"
            if get("admin_username"):
                settings["admin_username"] = get("admin_username").strip()
            if get("new_password"):
                settings["password_hash"] = hashlib.sha256(
                    get("new_password").encode()).hexdigest()
            save_json(SETTINGS_FILE, settings)
            self.redirect("/")
            return
        if path == "/test-telegram":
            telegram_notify("✅ HydraW test message")
            self.redirect("/")
            return
        if path == "/restart-hydra":
            run(["systemctl", "restart", "hydra"])
            data = load_data()
            log_event(data, "Hydra service restarted from panel")
            save_json(DATA_FILE, data)
            telegram_notify("🔄 Hydra service restarted")
            self.redirect("/")
            return
        if path == "/restore":
            try:
                restored = json.loads(get("backup"))
                if "customers" in restored:
                    save_json(DATA_FILE, restored)
            except Exception:
                pass
            self.redirect("/")
            return
        if path in ("/locations/add", "/locations/delete",
                    "/locations/sync", "/resellers/add",
                    "/resellers/delete", "/nodes/add",
                    "/nodes/delete") and not self.is_admin():
            self.send_html("Admin only", 403)
            return
        if path in ("/nodes/add", "/nodes/delete"):
            data = load_data()
            if path == "/nodes/add":
                name = get("name").strip()
                if name and get("url") and name not in \
                        [n["name"] for n in data["nodes"]]:
                    data["nodes"].append({"name": name,
                                          "url": get("url").strip(),
                                          "token": get("token").strip()})
                    log_event(data, f"Node added: {name}")
            else:
                data["nodes"] = [n for n in data["nodes"]
                                 if n["name"] != get("name").strip()]
            save_json(DATA_FILE, data)
            self.redirect("/")
            return
        if path in ("/resellers/add", "/resellers/delete"):
            data = load_data()
            if path == "/resellers/add":
                username = get("username").strip()
                if username and get("password") and username not in \
                        [r["username"] for r in data["resellers"]]:
                    data["resellers"].append({
                        "username": username,
                        "password_hash": hashlib.sha256(
                            get("password").encode()).hexdigest(),
                        "quota_customers": safe_int(get("quota_customers"), 10, 0, 100000),
                        "quota_gb": safe_int(get("quota_gb"), 500, 0, 1000000)})
                    log_event(data, f"Reseller added: {username}")
            else:
                username = get("username").strip()
                data["resellers"] = [r for r in data["resellers"]
                                     if r["username"] != username]
                log_event(data, f"Reseller removed: {username}")
            save_json(DATA_FILE, data)
            self.redirect("/")
            return
        if path in ("/locations/add", "/locations/delete",
                    "/locations/sync"):
            data = load_data()
            if path == "/locations/add":
                name = get("name").strip()
                port = safe_int(get("port"), 0, 0, 65535)
                if name and name not in [x["name"]
                                         for x in data["locations"]]:
                    cc = next((x["country_code"] for x in
                               windscribe_locations()
                               if x["name"] == name), "")
                    data["locations"].append(
                        {"name": name, "port": port, "cc": cc})
                    log_event(data, f"Location added: {name}")
            elif path == "/locations/delete":
                name = get("name").strip()
                data["locations"] = [x for x in data["locations"]
                                     if x["name"] != name]
                log_event(data, f"Location removed: {name}")
            else:
                rc, out = run(["hydra", "export"])
                try:
                    fronts = json.loads(out).get("fronts", [])
                    synced = []
                    for f in fronts:
                        port = f.get("entry_port", 0)
                        if port >= PORT_BASE:
                            continue  # customer entry, not owner's
                        name = str(f.get("location", "")).split("·")[0].strip()
                        if name and name not in [x["name"] for x in synced]:
                            cc = next((x["country_code"] for x in
                                       windscribe_locations()
                                       if x["name"] == name), "")
                            synced.append({"name": name,
                                           "port": port, "cc": cc})
                    if synced:
                        data["locations"] = synced
                        log_event(data, "Locations synced from Hydra: "
                                  + ", ".join(x["name"] for x in synced))
                except Exception:
                    pass
            save_json(DATA_FILE, data)
            self.redirect("/")
            return
        if path == "/bulk":
            data = load_data()
            user = self.session_user() or {}
            ids = [int(x) for x in form.get("ids", []) if x.isdigit()]
            action = get("action")
            for cust in list(data["customers"]):
                if cust["id"] not in ids:
                    continue
                if user.get("role") != "admin" and \
                        cust.get("owner", "admin") != user.get("username"):
                    continue
                if action == "extend":
                    cust["expiry"] += 30 * 86400
                    if not cust["enabled"]:
                        set_enabled(cust, True)
                elif action == "disable":
                    set_enabled(cust, False)
                elif action == "enable":
                    set_enabled(cust, True)
                elif action == "delete":
                    set_enabled(cust, False)
                    cleanup_customer(cust)
                    data["customers"].remove(cust)
            log_event(data, f"Bulk {action} on {len(ids)} customers")
            save_json(DATA_FILE, data)
            self.redirect("/")
            return
        data = load_data()
        cid = safe_int(get("id"), 0)
        cust = next((c for c in data["customers"] if c["id"] == cid), None)
        user = self.session_user() or {}
        if cust and user.get("role") != "admin" and \
                cust.get("owner", "admin") != user.get("username"):
            self.send_html("Not your customer", 403)
            return
        if cust:
            if path == "/toggle":
                set_enabled(cust, not cust["enabled"])
                log_event(data, f"{cust['name']}: "
                          + ("enabled" if cust["enabled"] else "disabled"))
            elif path == "/delete":
                set_enabled(cust, False)
                cleanup_customer(cust)
                data["customers"] = [c for c in data["customers"]
                                     if c["id"] != cid]
                log_event(data, f"Customer deleted: {cust['name']}")
            elif path == "/extend":
                cust["expiry"] += safe_int(get("days"), 30, 1, 3650) * 86400
                if not cust["enabled"]:
                    set_enabled(cust, True)
                log_event(data, f"{cust['name']} extended")
            elif path == "/reset":
                reset_counters(cust)
                log_event(data, f"Usage reset for {cust['name']}")
            elif path in ("/edit", "/customer-edit"):
                cust["name"] = get("name") or cust["name"]
                new_cap = safe_float(get("cap_gb"), cust["cap_gb"], 0.01, 100000)
                if user.get("role") == "reseller":
                    reseller = next((r for r in data.get("resellers", [])
                                     if r["username"] == user["username"]),
                                    {})
                    others = sum(c["cap_gb"] for c in data["customers"]
                                 if c.get("owner") == user["username"]
                                 and c["id"] != cid)
                    if others + new_cap > reseller.get("quota_gb", 0):
                        self.send_html("Reseller volume quota exceeded", 403)
                        return
                cust["cap_gb"] = new_cap
                cust["note"] = get("note")
                if "tag" in form:
                    cust["tag"] = get("tag").strip()
                if "telegram_chat" in form:
                    cust["telegram_chat"] = get("telegram_chat").strip()
                log_event(data, f"{cust['name']} edited")
            save_json(DATA_FILE, data)
        self.redirect("/")


if __name__ == "__main__":
    if not PASSWORD:
        raise SystemExit("PANEL_PASSWORD env var is required")
    ensure_accounting()
    for cust in load_data()["customers"]:
        for entry in cust_entries(cust):
            add_counter(cust["id"], entry["location"], entry["port"],
                        cust.get("rate_mbps", 0))
    def _enforcer():
        last_backup_day = ""
        last_update_check_day = ""
        while True:
            time.sleep(60)
            try:
                enforce_limits()
                health_check()
                snapshot_customer_history()
                settings = load_settings()
                today = time.strftime("%Y-%m-%d")
                update_url = (settings.get("update_url", "").strip() or
                              "https://raw.githubusercontent.com/Abolfazljy/hydraw/main/version.json")
                if update_url and today != last_update_check_day:
                    last_update_check_day = today
                    try:
                        req = urllib.request.Request(
                            update_url,
                            headers={"User-Agent": "hydra-panel"})
                        with urllib.request.urlopen(req, timeout=20) as resp:
                            info = json.loads(resp.read().decode())
                        if info.get("version") and \
                                info["version"] != PANEL_VERSION:
                            telegram_notify(
                                f"⬆ HydraW update available: "
                                f"{info['version']} (current "
                                f"{PANEL_VERSION}). Open Settings → "
                                "Panel update to install.")
                    except Exception:
                        pass
                if settings.get("daily_backup", True) and \
                        today != last_backup_day and \
                        time.localtime().tm_hour >= 3:
                    if telegram_send_document(
                            DATA_FILE, f"🗄 HydraW daily backup {today}"):
                        last_backup_day = today
            except Exception:
                pass

    def _sampler():
        while True:
            try:
                sample_rates()
            except Exception:
                pass
            time.sleep(10)
    threading.Thread(target=_enforcer, daemon=True).start()
    threading.Thread(target=_sampler, daemon=True).start()
    threading.Thread(target=telegram_bot_loop, daemon=True).start()
    print(f"HydraW v13 on port {PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
