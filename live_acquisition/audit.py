from __future__ import annotations

import hashlib
import json
import re
import threading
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
        self._lock = threading.Lock()
        self._entries: list[dict[str, Any]] = []

    def record(self, action: str, **details: Any) -> None:
        entry = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": action,
            "details": _redact(details),
        }
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
                handle.flush()
            self._entries.append(entry)

    def snapshot(self, start: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._entries[start:], default=str))

    @property
    def entry_count(self) -> int:
        with self._lock:
            return len(self._entries)

    def sha256(self) -> str:
        digest = hashlib.sha256()
        with self.path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    def command(self, command: str, **details: Any) -> None:
        self.record("DEVICE_COMMAND", command=command, **details)
