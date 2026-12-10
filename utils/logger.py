import json
import os
from datetime import datetime

LOG_FILE = "data/threat_logs.json"

def _read_logs():
    if not os.path.exists(LOG_FILE):
        return []
    try:
        with open(LOG_FILE, "r") as f:
            return json.load(f)
    except:
        return []

def log_event(event_type, source_ip=None, details=None):
    logs = _read_logs()

    event = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        "source_ip": source_ip,
        "details": details
    }

    logs.append(event)

    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=4)

    print(f"📌 Logged Event → {event_type}")