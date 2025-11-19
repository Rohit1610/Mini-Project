# data.py
import pyshark
import numpy as np
import pandas as pd

TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


# --------------------------------------------------------------
# LIVE CAPTURE
# --------------------------------------------------------------
def capture_live(interface="Wi-Fi"):
    print(f"[INFO] Starting live capture on {interface}")
    capture = pyshark.LiveCapture(interface=interface, tshark_path=TSHARK_PATH)

    for pkt in capture.sniff_continuously():
        try:
            print("[PKT]", pkt.highest_layer)
        except:
            print("[PKT] Received")
        yield pkt


# --------------------------------------------------------------
# PCAP READER
# --------------------------------------------------------------
def read_pcap(path):
    cap = pyshark.FileCapture(path, tshark_path=TSHARK_PATH, keep_packets=False)
    for pkt in cap:
        yield pkt


# --------------------------------------------------------------
# SAFE FEATURE EXTRACTION (ALWAYS RETURNS A VECTOR)
# --------------------------------------------------------------
def extract_features(packet):
    """
    ALWAYS returns a feature vector for scoring:
        [src_port, dst_port, length, proto_num]

    Even NON-IP packets (ARP, ICMP, WIFI mgmt frames) get fallback features.
    """
    try:
        # ===========================
        # Case 1: Normal IP packets
        # ===========================
        if hasattr(packet, "ip"):
            proto = getattr(packet, "transport_layer", None)

            # ports
            src_port, dst_port = 0, 0
            if proto and hasattr(packet, proto):
                layer = getattr(packet, proto)
                try:
                    src_port = int(getattr(layer, "srcport", 0) or 0)
                    dst_port = int(getattr(layer, "dstport", 0) or 0)
                except:
                    pass

            # length
            try:
                length = int(getattr(packet, "length", 0) or 0)
            except:
                length = 0

            # protocol number
            if proto == "TCP":
                proto_num = 6
            elif proto == "UDP":
                proto_num = 17
            else:
                try:
                    proto_num = int(packet.ip.proto)
                except:
                    proto_num = 0

            return np.array([src_port, dst_port, length, proto_num], dtype=float)

        # ======================================================
        # Case 2: NON-IP packet fallback (ARP, ICMP, 802.11 Wi-Fi)
        # ======================================================
        # These packets DON'T have IP / ports → but we STILL score them
        length = 0
        try:
            length = int(getattr(packet, "length", 0) or 0)
        except:
            pass

        # fallback vector
        return np.array([0, 0, length, 0], dtype=float)

    except:
        # final fallback
        return np.array([0, 0, 0, 0], dtype=float)


# --------------------------------------------------------------
# CSV LOADER FOR OFFLINE MODE
# --------------------------------------------------------------
def extract_csv_rows(csv_file):
    df = pd.read_csv(csv_file)
    df = df.select_dtypes(include=["int64", "float64"])
    return df.values.tolist()
