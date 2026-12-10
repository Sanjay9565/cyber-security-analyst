import os
import json
import threading
import ctypes
import sys

from flask import Flask, render_template, jsonify, request

from detector_engine import start_engine, get_engine_state
from utils.firewall import unblock_ip
from config import BLOCKED_IPS_FILE, LOG_FILE

# =========================
# ADMIN CHECK (Required for Sniff + Firewall)
# =========================

def run_as_admin():
    if ctypes.windll.shell32.IsUserAnAdmin():
        return
    ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable,
        " ".join(sys.argv), None, 1
    )
    sys.exit()

run_as_admin()

# =========================
# INIT FLASK
# =========================

app = Flask(__name__)

# =========================
# START DETECTION ENGINE
# =========================

engine_thread = threading.Thread(
    target=start_engine,
    daemon=True
)
engine_thread.start()

# =========================
# HELPER FUNCTIONS
# =========================

def read_logs():
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, "r") as f:
        return json.load(f)

def read_blocked_ips():
    if not os.path.exists(BLOCKED_IPS_FILE):
        return []
    with open(BLOCKED_IPS_FILE, "r") as f:
        return json.load(f)

# =========================
# ROUTES
# =========================

@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/blocked")
def blocked_page():
    return render_template("blocked_ips.html")

@app.route("/logs")
def logs_page():
    return render_template("logs.html")

# =========================
# API ROUTES
# =========================

@app.route("/api/state")
def api_state():
    return jsonify(get_engine_state())

@app.route("/api/logs")
def api_logs():
    return jsonify(read_logs())

@app.route("/api/blocked_ips")
def api_blocked_ips():
    return jsonify(read_blocked_ips())

@app.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    success = unblock_ip(ip)
    return jsonify({"success": success})

# =========================
# RUN SERVER
# =========================

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)