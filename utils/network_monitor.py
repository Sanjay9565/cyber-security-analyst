import threading
import time
import ctypes
import os
import sys
from scapy.all import sniff, IP
import pandas as pd
import joblib
from collections import defaultdict

from utils.feature_extractor import extract_features
from utils.firewall import block_ip
from utils.logger import log_event
from config import MODEL_PATH, ENCODER_PATH, NETWORK_INTERFACE, DOS_THRESHOLD

# =========================
# ADMIN CHECK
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

print("🔄 Initializing Detection Engine...")

model = joblib.load(MODEL_PATH)
label_encoder = joblib.load(ENCODER_PATH)

print("✅ ML Model Loaded")

# =========================
# ENGINE STATE
# =========================

engine_state = {
    "engine_running": False,
    "packets_processed": 0,
    "blocked_ips": 0,
    "alerts": [],
    "recent_ips": [],
    "malicious_count": 0
}

ip_counter = defaultdict(int)
ip_time = defaultdict(float)
TIME_WINDOW = 5

# =========================
# DoS Detection
# =========================

def is_dos(ip):
    now = time.time()

    if now - ip_time[ip] > TIME_WINDOW:
        ip_counter[ip] = 0

    ip_time[ip] = now
    ip_counter[ip] += 1

    return ip_counter[ip] > DOS_THRESHOLD

# =========================
# Packet Processor
# =========================

def process_packet(packet):

    if not packet.haslayer(IP):
        return

    source_ip = packet[IP].src
    engine_state["packets_processed"] += 1

    engine_state["recent_ips"].append({
        "ip": source_ip,
        "time": time.strftime("%H:%M:%S")
    })

    # Keep last 20 only
    engine_state["recent_ips"] = engine_state["recent_ips"][-20:]

    # DoS detection
    if is_dos(source_ip):

        if block_ip(source_ip):
            engine_state["blocked_ips"] += 1
            engine_state["malicious_count"] += 1

            alert = {
                "ip": source_ip,
                "type": "DoS Attack",
                "time": time.strftime("%H:%M:%S")
            }

            engine_state["alerts"].append(alert)
            log_event("DoS Attack", source_ip)

        return

    # ML detection
    features = extract_features(packet)

    if not features:
        return

    df = pd.DataFrame([features])
    df = df.reindex(columns=model.feature_names_in_, fill_value=0)

    try:
        prediction = model.predict(df)[0]
        label = label_encoder.inverse_transform([prediction])[0]

        if label != "BENIGN":

            if block_ip(source_ip):
                engine_state["blocked_ips"] += 1
                engine_state["malicious_count"] += 1

                alert = {
                    "ip": source_ip,
                    "type": label,
                    "time": time.strftime("%H:%M:%S")
                }

                engine_state["alerts"].append(alert)
                log_event(label, source_ip)

    except:
        pass

# =========================
# Start Engine
# =========================

def start_engine():

    if engine_state["engine_running"]:
        return

    engine_state["engine_running"] = True

    thread = threading.Thread(
        target=lambda: sniff(
            prn=process_packet,
            store=False,
            filter="ip",
            iface=NETWORK_INTERFACE
        ),
        daemon=True
    )

    thread.start()
    print("🚀 Monitoring Started")

def get_engine_state():
    return engine_state