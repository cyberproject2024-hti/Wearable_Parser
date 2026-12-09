"""Application settings stored as local JSON, without Qt dependencies."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path


def default_data_dir() -> Path:
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "WearableParser"


@dataclass
class AppSettings:
    data_dir: str = str(default_data_dir())
    default_export_dir: str = str(Path.home() / "Documents")
    timezone: str = "Asia/Kolkata"
    appearance: str = "light"
    log_level: str = "INFO"
    log_dir: str = ""
    log_retention_days: int = 30
    temp_dir: str = ""
    clear_temp_on_exit: bool = True
    examiner_name: str = ""

    @classmethod
    def load(cls, path: str | Path | None = None) -> "AppSettings":
        settings_path = Path(path) if path else default_data_dir() / "settings.json"
        if not settings_path.exists():
            return cls()
        values = json.loads(settings_path.read_text(encoding="utf-8"))
        if not isinstance(values, dict):
            raise ValueError(f"Settings file must contain a JSON object: {settings_path}")
        allowed = cls.__dataclass_fields__
        return cls(**{key: value for key, value in values.items() if key in allowed})

    def save(self, path: str | Path | None = None) -> Path:
        settings_path = Path(path) if path else default_data_dir() / "settings.json"
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(
            json.dumps(asdict(self), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return settings_path
