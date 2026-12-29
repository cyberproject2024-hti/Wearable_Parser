from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

_SECRET_KEY = re.compile(r"(?:password|passphrase|pairing.?token|secret|credential)", re.I)
_INLINE_SECRET = re.compile(
    r"(?i)(--password(?:=|\s+)|--passphrase(?:=|\s+)|password=|passphrase=)([^\s]+)"
)


def _redact(value: Any, key: str = "") -> Any:
    if _SECRET_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {name: _redact(item, str(name)) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    if isinstance(value, str):
        return _INLINE_SECRET.sub(r"\1[REDACTED]", value)
    return value


class AcquisitionAuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, action: str, **details: Any) -> None:
        entry = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": action,
            "details": _redact(details),
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
            handle.flush()

    def command(self, command: str, **details: Any) -> None:
        self.record("DEVICE_COMMAND", command=command, **details)
