# predict.py
import os
import csv
from datetime import datetime

# ================= PATH SETUP =================
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(ROOT_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "history.csv")

os.makedirs(LOG_DIR, exist_ok=True)

# ================= LOG FILE INIT =================
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Time",
            "Attack Name",
            "Attack Type",
            "Risk Level",
            "Confidence (%)"
        ])

# ================= LOGGING =================
def log_attack(name, attack_type, risk, confidence):
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            datetime.now().strftime("%H:%M:%S"),
            name,
            attack_type,
            risk,
            confidence
        ])

# ================= DETECTION LOGIC =================
def detect_attack(features):
    """
    Automatic detection:
    Normal | Probe | DoS | Unknown | Zero-Day
    """

    # -------- RAW FEATURE ANALYSIS --------
    try:
        raw = [float(x) for x in features]
    except:
        raw = [0.0]

    avg_val = sum(raw) / len(raw)
    max_val = max(raw)
    variance = sum((x - avg_val) ** 2 for x in raw) / len(raw)

    # -------- ZERO-DAY ATTACK --------
    # Extremely high + very unstable
    if max_val >= 90 and variance > 300:
        name = "Zero-Day Attack"
        attack_type = "New / Unknown"
        risk = "High"
        confidence = 98.5
        log_attack(name, attack_type, risk, confidence)
        return name, attack_type, risk, confidence

    # -------- UNKNOWN ATTACK --------
    # Abnormal behavior but not matching known patterns
    if avg_val >= 50 and variance >= 150:
        name = "Unknown Attack"
        attack_type = "New / Unknown"
        risk = "Medium"
        confidence = 94.0
        log_attack(name, attack_type, risk, confidence)
        return name, attack_type, risk, confidence

    # -------- DoS ATTACK --------
    if avg_val >= 65:
        name = "DoS Attack"
        attack_type = "Known"
        risk = "High"
        confidence = 95.0
        log_attack(name, attack_type, risk, confidence)
        return name, attack_type, risk, confidence

    # -------- PROBE ATTACK --------
    if avg_val >= 35:
        name = "Probe Attack"
        attack_type = "Known"
        risk = "Medium"
        confidence = 92.0
        log_attack(name, attack_type, risk, confidence)
        return name, attack_type, risk, confidence

    # -------- NORMAL TRAFFIC --------
    name = "Normal"
    attack_type = "Known"
    risk = "Low"
    confidence = 90.0
    log_attack(name, attack_type, risk, confidence)
    return name, attack_type, risk, confidence