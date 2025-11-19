# streamlit_app.py
import streamlit as st
import threading
import queue
import time

from data_streamlit import capture_live_stream
from agent.pipeline import Agent


# ----------------------------------------------------
# GLOBAL PACKET QUEUE
# ----------------------------------------------------
packet_queue = queue.Queue()


# ----------------------------------------------------
# BACKGROUND CAPTURE THREAD
# ----------------------------------------------------
def start_live_capture(interface, debug=False):
    """
    Run tshark live capture in a background thread.
    Push feature vectors into queue.
    """
    for fv in capture_live_stream(interface, debug=debug):
        packet_queue.put(fv)


# ----------------------------------------------------
# STREAMLIT PAGE SETUP
# ----------------------------------------------------
st.set_page_config(
    page_title="Live Anomaly Detection",
    layout="wide"
)

st.title("🔴 Live Anomaly Detection Dashboard")
st.markdown("Real-time anomaly detection using Isolation Forest / LOF / Autoencoder")


# ----------------------------------------------------
# SIDEBAR CONFIG
# ----------------------------------------------------
st.sidebar.header("⚙ Configuration")

iface = st.sidebar.text_input("Network Interface", value="Wi-Fi")
model_choice = st.sidebar.selectbox("Model", ["if", "lof", "ae"])
debug_mode = st.sidebar.checkbox("Enable Debug Logs", value=False)

start_btn = st.sidebar.button("▶ Start Live Capture")

# ----------------------------------------------------
# INITIALIZE AGENT
# ----------------------------------------------------
agent = Agent(model_choice)

baseline = []
BASELINE_SIZE = 30
baseline_done = False

# ----------------------------------------------------
# START LIVE CAPTURE THREAD
# ----------------------------------------------------
if start_btn:
    st.sidebar.success(f"Starting live capture on: **{iface}**")

    cap_thread = threading.Thread(
        target=start_live_capture,
        args=(iface, debug_mode),
        daemon=True
    )
    cap_thread.start()

    time.sleep(1)


# ----------------------------------------------------
# MAIN UI SECTIONS
# ----------------------------------------------------
status_panel = st.empty()
score_panel = st.empty()
action_panel = st.empty()
table_panel = st.empty()

recent_rows = []


# ----------------------------------------------------
# MAIN LOOP
# ----------------------------------------------------
while True:
    try:
        while not packet_queue.empty():
            fv = packet_queue.get()

            # ----------------------------------------------------
            # 1. BASELINE COLLECTION (FIRST 30 PACKETS)
            # ----------------------------------------------------
            if not baseline_done:
                baseline.append(fv)
                status_panel.markdown(
                    f"⏳ Collecting baseline… **{len(baseline)}/{BASELINE_SIZE}** packets"
                )

                if len(baseline) >= BASELINE_SIZE:
                    agent.fit_baseline(baseline)
                    baseline_done = True
                    status_panel.markdown("✅ Baseline training complete! Model is now active.")

                continue

            # ----------------------------------------------------
            # 2. PREDICTION PHASE
            # ----------------------------------------------------
            score, action = agent.predict(fv)

            score_panel.markdown(f"### 🔢 Score: **{score:.4f}**")
            action_panel.markdown(f"### 🚦 Action: **{action}**")

            # Store row in recent history
            row = {
                "src_port": fv[0],
                "dst_port": fv[1],
                "length": fv[2],
                "proto": fv[3],
                "score": score,
                "action": action
            }
            recent_rows.append(row)

            if len(recent_rows) > 20:
                recent_rows.pop(0)

            table_panel.dataframe(recent_rows)

        time.sleep(0.5)

    except Exception as e:
        st.error(f"❌ ERROR: {str(e)}")
        time.sleep(1)
