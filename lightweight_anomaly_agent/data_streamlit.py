# data_streamlit.py
"""
Streamlit-safe live packet capture using TShark (NO PyShark, NO asyncio).
Outputs simple numeric feature vectors for the anomaly detection agent.
"""

import subprocess
import numpy as np


# SET YOUR TSHARK PATH (Windows)
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


def capture_live_stream(interface="Wi-Fi", debug=False):
    """
    Generator that yields feature vectors from live traffic using tshark.
    This is 100% safe to use inside Streamlit threads.

    Output vector format:
        [src_port, dst_port, length, proto_num]
    """

    # -T fields → extract only minimal info
    # Adjust TCP/UDP fields if needed
    cmd = fr'"{TSHARK_PATH}" -i {interface} -T fields ' \
          r'-e tcp.srcport -e tcp.dstport -e frame.len -e _ws.col.Protocol'

    if debug:
        print(f"[DEBUG] Running TShark command: {cmd}")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,       # suppress warnings
        shell=True,
        bufsize=1
    )

    for raw in proc.stdout:
        try:
            line = raw.decode(errors="ignore").strip()
        except:
            continue

        if not line:
            continue

        parts = line.split("\t")
        if len(parts) < 4:
            continue

        sport, dport, length, proto = parts

        # Convert numeric fields
        try:
            sport = int(sport) if sport else 0
            dport = int(dport) if dport else 0
            length = int(length)
        except:
            continue

        # Map protocol name → numeric value
        proto_u = proto.upper()
        if proto_u == "TCP":
            proto_num = 6
        elif proto_u == "UDP":
            proto_num = 17
        else:
            proto_num = 0

        vec = np.array([sport, dport, length, proto_num], dtype=float)

        if debug:
            print("[VECTOR]", vec)

        yield vec
