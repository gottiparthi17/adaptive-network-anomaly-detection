# run_system.py
import os
import threading

def start_dashboard():
    os.system("streamlit run dashboard/app.py")

def start_sniffer():
    from realtime.packet_sniffer import start_sniffing
    start_sniffing()

print("[SYSTEM] Starting Adaptive IDS...")

t1 = threading.Thread(target=start_dashboard)
t2 = threading.Thread(target=start_sniffer)

t1.start()
t2.start()