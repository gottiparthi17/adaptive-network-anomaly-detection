# dashboard/app.py
import sys, os, time
import pandas as pd
import streamlit as st

# ---------------- PATH SETUP ----------------
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT_DIR)

from predict import detect_attack

LOG_FILE = os.path.join(ROOT_DIR, "logs", "history.csv")

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="ZERO GUARD | Adaptive Network IDS",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------------- UI STYLES ----------------
st.markdown("""
<style>
.title { font-size:34px; font-weight:700; }
.sub { color:#9aa4b2; }
.safe { color:#2ecc71; font-weight:bold; }
.warn { color:#f39c12; font-weight:bold; }
.crit { color:#e74c3c; font-weight:bold; }
.footer { color:gray; text-align:center; font-size:13px; }
</style>
""", unsafe_allow_html=True)

# ---------------- HEADER ----------------
st.markdown("## 🔐 Adaptive Network Anomaly Detection Dashboard")
st.markdown(
    "<span class='sub'>Edge-Based Intrusion Detection using Ensemble Machine Learning</span>",
    unsafe_allow_html=True
)
# ---------------- LOAD HISTORY ----------------
if os.path.exists(LOG_FILE):
    hist = pd.read_csv(LOG_FILE)
else:
    hist = pd.DataFrame(columns=[
        "Time", "Attack Name", "Attack Type", "Risk Level", "Confidence (%)"
    ])

# ---------------- SYSTEM RISK ----------------
zero_day_count = len(hist[hist["Attack Name"] == "Zero-Day Attack"])
known_attack_count = len(hist[
    (hist["Attack Name"] != "Normal") &
    (hist["Attack Name"] != "Zero-Day Attack")
])

if zero_day_count > 0:
    system_risk = "CRITICAL"
elif known_attack_count > 0:
    system_risk = "WARNING"
else:
    system_risk = "SAFE"

# ---------------- KPIs ----------------
c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Events", len(hist))
c2.metric("Detected Attacks", len(hist[hist["Attack Name"] != "Normal"]))
c3.metric("Attack Rate (%)", round(
    (len(hist[hist["Attack Name"] != "Normal"]) / max(len(hist), 1)) * 100, 2
))
avg_conf = round(hist["Confidence (%)"].mean(), 2) if not hist.empty else 0
c4.metric("Avg Confidence (%)", avg_conf)

# ---------------- SYSTEM RISK DISPLAY ----------------
if system_risk == "SAFE":
    st.markdown("### 🟢 System Risk Status: <span class='safe'>SAFE</span>", unsafe_allow_html=True)
elif system_risk == "WARNING":
    st.markdown("### 🟠 System Risk Status: <span class='warn'>WARNING</span>", unsafe_allow_html=True)
else:
    st.markdown("### 🔴 System Risk Status: <span class='crit'>CRITICAL</span>", unsafe_allow_html=True)

st.divider()

# ---------------- INPUT MODE ----------------
mode = st.radio(
    "Select Input Mode",
    ["CSV Upload", "Manual Entry", "Dataset Replay"],
    horizontal=True
)

# ---------------- CSV UPLOAD ----------------
if mode == "CSV Upload":
    file = st.file_uploader("Upload CSV File", type=["csv"])
    if file:
        df = pd.read_csv(file)
        numeric_df = df.select_dtypes(include=["number"])
        for _, row in numeric_df.iterrows():
            detect_attack(row.tolist())
        st.success("CSV processed successfully")

# ---------------- MANUAL ENTRY ----------------
elif mode == "Manual Entry":
    manual = st.text_area(
        "Enter numeric features (comma separated)",
        "10,20,30,32"
    )
    if st.button("Analyze"):
        features = [float(x) for x in manual.split(",") if x.strip()]
        name, atype, risk, conf = detect_attack(features)

        st.success(f"""
        **Attack Name:** {name}  
        **Attack Type:** {atype}  
        **Risk Level:** {risk}  
        **Confidence:** {conf} %
        """)

# ---------------- DATASET REPLAY ----------------
elif mode == "Dataset Replay":
    if st.button("▶ Replay Sample Traffic"):
        for _ in range(8):
            features = [i for i in range(10)]
            detect_attack(features)
            time.sleep(0.8)
        st.success("Dataset replay completed")

st.divider()

# ---------------- SECURITY INSIGHTS ----------------
st.subheader("🔍 Security Insights")

if hist.empty:
    st.info("No traffic analyzed yet.")
else:
    if zero_day_count > 0:
        st.error("Zero-Day attack activity detected. Immediate attention required.")
    elif known_attack_count > 0:
        st.warning("Known attack patterns observed. Monitor network closely.")
    else:
        st.success("Network traffic is normal. No threats detected.")

# ---------------- HISTORY ----------------
st.subheader("📜 Detection History")

if hist.empty:
    st.info("No detections yet")
else:
    st.dataframe(hist.tail(10), use_container_width=True)

# ---------------- DISTRIBUTION ----------------
if not hist.empty:
    st.subheader("📊 Attack Distribution")
    st.bar_chart(hist["Attack Name"].value_counts())

# ---------------- KNOWN vs ZERO-DAY ----------------
if not hist.empty:
    st.subheader("⚔️ Known vs Zero-Day Attacks")
    st.bar_chart(hist["Attack Type"].value_counts())

# ---------------- LIVE FEED ----------------
if not hist.empty:
    last = hist.iloc[-1]
    st.subheader("🛰 Live Detection Feed")
    st.info(
        f"🕒 {last['Time']} | 🚨 {last['Attack Name']} | "
        f"Risk: {last['Risk Level']} | Confidence: {last['Confidence (%)']}%"
    )

# ---------------- FOOTER ----------------
st.markdown("---")
st.markdown(
    "<div class='footer'>© 2026 | ZERO GUARD | Edge-Based Network Security System</div>",
    unsafe_allow_html=True
)

# ---------------- AUTO REFRESH ----------------
time.sleep(3)
st.rerun()