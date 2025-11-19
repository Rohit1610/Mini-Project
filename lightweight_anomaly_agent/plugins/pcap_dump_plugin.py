# plugins/pcap_dump_plugin.py
"""
Example plugin: dumps flow meta to a CSV or a PCAP file path (PCAP require complex stitching; simplified here).
This plugin demonstrates storage plugin concept.
"""
import csv
from typing import Dict, Any
import os

class FlowCSVDumpPlugin:
    def __init__(self, path="anomalous_flows.csv"):
        self.path = path
        self._init_file()

    def _init_file(self):
        exists = os.path.exists(self.path)
        if not exists:
            with open(self.path, "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["timestamp","src","dst","sport","dport","proto","action","score","reason","meta"])

    def on_alert(self, record: Dict[str,Any]):
        self._append(record)

    def on_block(self, record: Dict[str,Any]):
        self._append(record)

    def _append(self, record):
        tup = record.get("flow", ())
        src, dst, sport, dport, proto = tup
        with open(self.path, "a", newline="") as f:
            w = csv.writer(f)
            w.writerow([record.get("timestamp"), src, dst, sport, dport, proto, record.get("action"), record.get("score"), record.get("reason"), str(record.get("meta"))])
