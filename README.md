# Malicious Tracker

A Windows-based network traffic monitoring and intrusion detection dashboard built with Flask, Scapy, and a pre-trained Machine Learning model.

## Features
- **Live Packet Inspection:** Captures IP packets on the configured network interface (`NETWORK_INTERFACE` in `config.py`) using Scapy.
- **ML Threat Classification:** Extracts packet features (`utils/feature_extractor.py`) and classifies traffic using `models/malicious_traffic_model.pkl` and `models/label_encoder.pkl`.
- **DoS Detection & Automated Firewall Blocking:** Detects high-rate traffic above `DOS_THRESHOLD` and blocks/unblocks malicious source IPs via Windows Firewall (`netsh advfirewall`).
- **Web Dashboard & APIs:** Flask web interface (`app.py`) serving dashboard, blocked IPs, threat logs, and JSON endpoints (`/api/state`, `/api/logs`, `/api/blocked_ips`, `/api/unblock/<ip>`).

## Project Structure
```text
malicious_tracker/
├── app.py                  # Flask application & server entry point
├── config.py               # Model paths, data file paths, and network settings
├── detector_engine.py      # Detection engine & process/network monitoring
├── requirements.txt        # Python dependencies
├── data/                   # Threat logs, blocked IPs, and system state JSON
├── metrics/                # Model evaluation plots (ROC, PR, Confusion Matrix, Feature Importance)
├── models/                 # Pre-trained ML model and label encoder (.pkl)
├── static/                 # CSS, JS, images, and alert animations
├── templates/              # HTML templates (layout, dashboard, blocked_ips, logs)
└── utils/                  # Feature extractor, firewall, logger, and network monitor
```

## Prerequisites
- **Windows OS** (uses Windows UAC elevation and `netsh advfirewall`)
- **Python 3.10+**
- **Npcap** (required on Windows for Scapy packet sniffing)
- **Administrator privileges** (required for packet capture and modifying Windows Firewall rules)

## Setup & Usage
1. Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. Run the application from an **Administrator** terminal inside `malicious_tracker/`:
   ```powershell
   python app.py
   ```
4. Open `http://localhost:5000` in your browser.
python -m venv .venv
   .venv\Scripts\activate
