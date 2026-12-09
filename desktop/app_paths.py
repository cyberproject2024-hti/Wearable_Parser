"""Resolve user-data and bundled-resource paths for desktop execution."""
from __future__ import annotations

import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from smartwatch_fw.settings import AppSettings, default_data_dir


@dataclass(frozen=True)
class AppPaths:
    user_data: Path
    cases: Path
    logs: Path
    temporary: Path
    exports: Path
    settings_file: Path

    @classmethod
    def from_settings(cls, settings: AppSettings) -> "AppPaths":
        user_data = Path(settings.data_dir).expanduser().resolve()
        logs = (
            Path(settings.log_dir).expanduser().resolve()
            if settings.log_dir
            else user_data / "logs"
        )
        temporary = (
            Path(settings.temp_dir).expanduser().resolve()
            if settings.temp_dir
            else user_data / "tmp"
        )
        exports = Path(settings.default_export_dir).expanduser().resolve()
        return cls(
            user_data=user_data,
            cases=user_data / "cases",
            logs=logs,
            temporary=temporary,
            exports=exports,
            settings_file=default_data_dir() / "settings.json",
        )

    @staticmethod
    def resources() -> Path:
        if getattr(sys, "frozen", False):
            return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        return Path(__file__).resolve().parents[1]

    def ensure_directories(self) -> None:
        for directory in (
            self.user_data,
            self.cases,
            self.logs,
            self.temporary,
            self.exports,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def copy_cases_to(self, destination: "AppPaths") -> None:
        source_cases = self.cases.resolve()
        target_cases = destination.cases.resolve()
        if source_cases == target_cases:
            return
        if source_cases in target_cases.parents or target_cases in source_cases.parents:
            raise ValueError("Source and destination case folders must not overlap.")
        if not source_cases.is_dir() or not any(source_cases.iterdir()):
            return
        if target_cases.exists() and any(target_cases.iterdir()):
            raise ValueError(
                "The new data folder already contains cases. Choose an empty case folder."
            )

        destination.user_data.mkdir(parents=True, exist_ok=True)
        staging_root = Path(
            tempfile.mkdtemp(prefix=".case-migration-", dir=destination.user_data)
        )
        try:
            staged_cases = staging_root / "cases"
            shutil.copytree(source_cases, staged_cases, symlinks=True)
            if target_cases.exists():
                target_cases.rmdir()
            staged_cases.rename(target_cases)
        finally:
            shutil.rmtree(staging_root)

    def clear_temporary_files(self) -> None:
        temporary = self.temporary.resolve()
        protected = (
            self.cases.resolve(),
            self.logs.resolve(),
            self.exports.resolve(),
            self.settings_file.resolve(),
        )
        if any(
            temporary == path or temporary in path.parents or path in temporary.parents
            for path in protected
        ):
            raise ValueError(
                "Temporary folder overlaps case, log, export, or settings storage."
            )
        if not temporary.exists():
            return
        for child in temporary.iterdir():
            if child.is_symlink() or not child.is_dir():
                child.unlink()
            else:
                shutil.rmtree(child)
