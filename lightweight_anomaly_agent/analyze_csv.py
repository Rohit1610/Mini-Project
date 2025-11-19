# analyze_csv.py
"""
Detailed CSV analyzer. Attempts to derive flow features if CSV is packet-level,
or uses existing flow features if present.
"""
import argparse
import numpy as np
import pandas as pd
from agent.pipeline import AnomalyAgent

def run(csv_path, safe, alert):
    df = pd.read_csv(csv_path)
    print("[*] Loaded rows:", len(df))
    # If flow-like features exist use them
    flow_cols = ["duration","total_bytes","pkts","avg_pkt_len","inter_arrivals_mean"]
    present = [c for c in flow_cols if c in df.columns]
    if len(present) >= 4:
        X = df[present].select_dtypes(include=[np.number]).values
        agent = AnomalyAgent(safe_threshold=safe, alert_threshold=alert)
        # baseline first part
        nbase = min(500, max(50, int(len(X)*0.1)))
        for row in X[:nbase]:
            agent.add_baseline_sample(row)
        agent.maybe_retrain()
        stats = {"IGNORE":0,"ALERT":0,"BLOCK":0}
        for i,row in enumerate(X):
            key = type("K",(object,),{"tuple":lambda self: (df.iloc[i].get("src","N/A"), df.iloc[i].get("dst","N/A"), df.iloc[i].get("sport",0), df.iloc[i].get("dport",0), df.iloc[i].get("proto",0))})()
            rec = agent.process_flow(key, row, {"row":i})
            stats[rec["action"]] += 1
            if rec["action"] != "IGNORE":
                print(i, rec)
        print("Summary:", stats)
    else:
        print("CSV does not contain flow-like columns. Try preprocessing to generate flow features using FlowAggregator from PCAP.")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True)
    parser.add_argument("--safe", type=float, default=0.02)
    parser.add_argument("--alert", type=float, default=0.05)
    args = parser.parse_args()
    run(args.csv, args.safe, args.alert)

if __name__ == "__main__":
    main()
