import json, time
from rich.console import Console
from rich.table import Table

class AlertSink:
    def __init__(self, jsonl_path=None):
        self.console = Console()
        self.jsonl_path = jsonl_path
        self._fh = open(jsonl_path, "a", encoding="utf-8") if jsonl_path else None

    def emit(self, alert):
        # Console
        table = Table(title=f"[bold]{alert['type'].upper()} ALERT[/bold]")
        for k, v in alert.items():
            if k == "type": 
                continue
            table.add_row(str(k), str(v))
        self.console.print(table)

        # JSONL
        if self._fh:
            self._fh.write(json.dumps(alert) + "\n")
            self._fh.flush()

    def __del__(self):
        if self._fh:
            self._fh.close()

def make_alert(kind, detail, rec):
    return {
        "type": kind,
        "ts": rec.get("ts"),
        "src": rec.get("src"),
        "dst": rec.get("dst"),
        "proto": rec.get("proto"),
        "sport": rec.get("sport"),
        "dport": rec.get("dport"),
        "len": rec.get("len"),
        "detail": detail,
    }
