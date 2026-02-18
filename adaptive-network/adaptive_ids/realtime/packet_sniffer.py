# realtime/packet_sniffer.py
import sys
import os

# add project root to Python path
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT_DIR)

from scapy.all import sniff
import random
from predict import detect_attack
def extract_features(packet):
    # simulated numerical features
    return [random.randint(0, 100) for _ in range(10)]

def process_packet(packet):
    result = detect_attack(extract_features(packet))
    print("[LIVE]", result)

def start_sniffing():
    print("[INFO] Live packet sniffing started...")
    sniff(prn=process_packet, store=False)