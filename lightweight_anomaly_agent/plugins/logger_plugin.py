# plugins/logger_plugin.py
from typing import Dict, Any
import json
from utils.structured_logger import write_json_line

class ConsoleStructuredLogger:
    def on_alert(self, record: Dict[str,Any]):
        print("[ALERT]", write_json_line(record))

    def on_block(self, record):
        print("[BLOCK]", write_json_line(record))

    def on_ignore(self, record):
        # silent for most ignore events to reduce noise
        pass

# Expose for pipeline convenience
class ConsoleStructuredLoggerPlugin(ConsoleStructuredLogger):
    pass
