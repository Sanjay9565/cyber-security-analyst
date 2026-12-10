import os

# Get absolute project root directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# =========================
# MODEL PATHS
# =========================

MODEL_PATH = os.path.join(BASE_DIR, "models", "malicious_traffic_model.pkl")
ENCODER_PATH = os.path.join(BASE_DIR, "models", "label_encoder.pkl")

# =========================
# DATA FILES
# =========================

BLOCKED_IPS_FILE = os.path.join(BASE_DIR, "data", "blocked_ips.json")
LOG_FILE = os.path.join(BASE_DIR, "data", "threat_logs.json")
SYSTEM_STATE_FILE = os.path.join(BASE_DIR, "data", "system_state.json")

# =========================
# NETWORK SETTINGS
# =========================

NETWORK_INTERFACE = "Wi-Fi"
DOS_THRESHOLD = 200