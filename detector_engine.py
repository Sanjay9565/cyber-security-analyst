import threading
import time
import psutil
import joblib
import pandas as pd
from collections import defaultdict

from scapy.all import sniff, IP
import threading
import time
import joblib
import pandas as pd


from utils.feature_extractor import extract_features
from utils.firewall import block_ip, unblock_ip

from config import *
from config import *
from utils.feature_extractor import extract_features
from utils.firewall import block_ip
from utils.logger import log_event

print("🔄 Initializing Detection Engine...")

# =========================
# LOAD ML COMPONENTS
# =========================

model = joblib.load(MODEL_PATH)
label_encoder = joblib.load(ENCODER_PATH)

print("✅ ML Components Loaded")

ip_counters = defaultdict(int)

engine_state = {
    "packets_processed": 0,
    "threats_detected": 0,
    "engine_running": True
}

# =========================
# PROCESS MONITORING
# =========================

def monitor_processes():

    print("🧠 Process Monitoring Started")

    while engine_state["engine_running"]:

        for proc in psutil.process_iter(['pid', 'name']):
            try:
                name = proc.info['name'].lower()

                if any(keyword in name for keyword in MALWARE_KEYWORDS):

                    proc.kill()

                    engine_state["threats_detected"] += 1

                    log_event(
                        "Malware Process Terminated",
                        details=name
                    )

            except:
                continue

        time.sleep(PROCESS_SCAN_INTERVAL)

# =========================
# NETWORK MONITORING
# =========================

def process_packet(packet):

    if not packet.haslayer(IP):
        return

    source_ip = packet[IP].src

    engine_state["packets_processed"] += 1
    ip_counters[source_ip] += 1

    # ✅ DoS Detection
    if ip_counters[source_ip] > DOS_THRESHOLD:

        if block_ip(source_ip):

            engine_state["threats_detected"] += 1

            log_event("DoS Attack Blocked", source_ip)

        return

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

                engine_state["threats_detected"] += 1

                log_event(
                    "Malicious Traffic Blocked",
                    source_ip,
                    label
                )

    except:
        pass

def monitor_network():

    print(f"🌐 Network Monitoring Started → {NETWORK_INTERFACE}")

    sniff(
        prn=process_packet,
        store=False,
        filter="ip",
        iface=NETWORK_INTERFACE
    )

# =========================
# ENGINE STARTER
# =========================

def start_engine():

    print("🚀 Starting Detection Engine")

    threading.Thread(target=monitor_processes, daemon=True).start()
    threading.Thread(target=monitor_network, daemon=True).start()

def get_engine_state():
    return engine_state