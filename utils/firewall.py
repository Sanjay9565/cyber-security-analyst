import subprocess
import json
import os
import subprocess
import json
from config import BLOCKED_IPS_FILE

BLOCKED_IPS_FILE = "data/blocked_ips.json"

def _load_blocked_ips():
    if not os.path.exists(BLOCKED_IPS_FILE):
        return []
    try:
        with open(BLOCKED_IPS_FILE, "r") as f:
            return json.load(f)
    except:
        return []

def _save_blocked_ips(ips):
    with open(BLOCKED_IPS_FILE, "w") as f:
        json.dump(ips, f, indent=4)

def block_ip(ip):
    blocked_ips = _load_blocked_ips()

    if ip in blocked_ips:
        return False  # Already blocked

    try:
        subprocess.run([
            "netsh", "advfirewall", "firewall",
            "add", "rule",
            f"name=Block_{ip}",
            "dir=in",
            "action=block",
            f"remoteip={ip}"
        ], check=True)

        blocked_ips.append(ip)
        _save_blocked_ips(blocked_ips)

        print(f"🚫 Blocked IP → {ip}")
        return True

    except subprocess.CalledProcessError as e:
        print(f"❌ Firewall Block Failed → {ip}")
        return False

def unblock_ip(ip):
    blocked_ips = _load_blocked_ips()

    if ip not in blocked_ips:
        return False

    try:
        subprocess.run([
            "netsh", "advfirewall", "firewall",
            "delete", "rule",
            f"name=Block_{ip}"
        ], check=True)

        blocked_ips.remove(ip)
        _save_blocked_ips(blocked_ips)

        print(f"✅ Unblocked IP → {ip}")
        return True

    except subprocess.CalledProcessError:
        print(f"❌ Firewall Unblock Failed → {ip}")
        return False