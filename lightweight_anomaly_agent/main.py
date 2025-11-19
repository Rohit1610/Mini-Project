import argparse
import numpy as np

from data import read_pcap, extract_csv_rows
from agent.pipeline import Agent


# -------------------------------------------------------
# Sanitize vectors (fix NaN, inf, huge values)
# -------------------------------------------------------
def clean_vector(vec):
    v = np.array(vec, dtype=float)

    # replace inf / -inf with 0
    v[np.isinf(v)] = 0.0

    # replace nan with 0
    v[np.isnan(v)] = 0.0

    # clamp extremely large/small values
    v = np.clip(v, -1e6, 1e6)

    return v


# -------------------------------------------------------
# Print score for each row/packet
# -------------------------------------------------------
def print_score(agent, vec):
    try:
        vec = clean_vector(vec)
        res = agent.predict_packet(vec)
        print(f"[{res['action']}] score={res['score']:.4f}")
    except Exception as e:
        print(f"[SKIPPED] invalid row: {e}")


# -------------------------------------------------------
# Run CSV mode
# -------------------------------------------------------
def run_csv(csv_path, model_name):
    print(f"[*] Running CSV {csv_path} (model={model_name})")

    # Extract all numeric rows
    rows = extract_csv_rows(csv_path)

    if len(rows) < 5:
        print("ERROR: CSV too small or not valid.")
        return

    # baseline = first 30 rows
    baseline = rows[:30]
    agent = Agent(model_name=model_name)
    agent.fit_baseline(baseline)

    print("[*] Baseline ready. Scoring rows...")

    for row in rows[30:]:
        print_score(agent, row)


# -------------------------------------------------------
# Run PCAP mode
# -------------------------------------------------------
def run_pcap(pcap_path, model_name):
    print(f"[*] Processing PCAP {pcap_path} (model={model_name})")

    vecs = []
    for pkt in read_pcap(pcap_path):
        v = extract_csv_rows(pkt)
        if v is not None:
            vecs.append(v)

    if len(vecs) < 30:
        print("Not enough packets.")
        return

    agent = Agent(model_name)
    agent.fit_baseline(vecs[:30])

    print("[*] Baseline ready. Scoring packets...")

    for v in vecs[30:]:
        print_score(agent, v)


# -------------------------------------------------------
# MAIN
# -------------------------------------------------------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", type=str, help="Path to CSV file")
    parser.add_argument("--pcap", type=str, help="Path to PCAP file")
    parser.add_argument("--model", type=str, default="if", help="if | lof | ae")

    args = parser.parse_args()

    if args.csv:
        run_csv(args.csv, args.model)
    elif args.pcap:
        run_pcap(args.pcap, args.model)
    else:
        print("Please provide --csv <file> or --pcap <file>")


if __name__ == "__main__":
    main()
