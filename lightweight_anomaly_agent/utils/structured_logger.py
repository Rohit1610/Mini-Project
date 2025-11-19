# utils/structured_logger.py
import json
from datetime import datetime

def write_json_line(obj):
    o = obj.copy() if isinstance(obj, dict) else {"event": str(obj)}
    # add ISO timestamp for readability
    o.setdefault("iso_ts", datetime.utcfromtimestamp(o.get("timestamp", 0) or 0).isoformat() + "Z")
    return json.dumps(o, default=str)
