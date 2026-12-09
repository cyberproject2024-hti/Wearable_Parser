"""Resolve optional command-line tools from an app-local folder or PATH."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable

TOOL_NAMES = ("binwalk", "unblob", "7z", "file", "exiftool", "strings", "editcap", "tshark")


class AnalysisCancelled(Exception):
    """Raised when an external analysis process is cooperatively cancelled."""


def _bundled_tools_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "tools"
    return Path(__file__).resolve().parent.parent / "tools"


def resolve_tool(name: str, bundled_dir: str | Path | None = None) -> str | None:
    directory = Path(bundled_dir) if bundled_dir is not None else _bundled_tools_dir()
    extensions = (".exe", "") if os.name == "nt" else ("",)
    names = (name, "binwalk3") if name == "binwalk" else (name,)
    candidates = [
        directory / "python-tools" / ("Scripts" if os.name == "nt" else "bin") / f"{tool}{extension}"
        for tool in names
        for extension in extensions
    ]
    if name == "strings":
        candidates.extend(
            directory / "sysinternals" / f"strings{extension}"
            for extension in extensions
        )
    candidates.extend(directory / f"{tool}{extension}" for tool in names for extension in extensions)
    if os.name == "nt":
        program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        program_files_x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        install_dirs = {
            "7z": (program_files / "7-Zip", program_files_x86 / "7-Zip"),
            "editcap": (program_files / "Wireshark", program_files_x86 / "Wireshark"),
            "tshark": (program_files / "Wireshark", program_files_x86 / "Wireshark"),
            "file": (program_files / "GnuWin32" / "bin", program_files_x86 / "GnuWin32" / "bin"),
            "exiftool": (program_files / "ExifTool", program_files_x86 / "ExifTool"),
        }
        candidates.extend(
            install_dir / f"{name}{extension}"
            for install_dir in install_dirs.get(name, ())
            for extension in extensions
        )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name)


def available(names: Iterable[str] = TOOL_NAMES) -> dict[str, str | None]:
    return {name: resolve_tool(name) for name in names}


def subprocess_creationflags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def run_command(command, timeout: float, *, should_cancel=None, text=True, errors=None):
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        errors=errors,
        stdin=subprocess.DEVNULL,
        creationflags=subprocess_creationflags(),
    )
    deadline = time.monotonic() + timeout
    while True:
        if should_cancel is not None and should_cancel():
            if process.poll() is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                if process.poll() is None:
                    process.kill()
                process.communicate()
            raise AnalysisCancelled("Analysis cancelled while an external tool was running")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if process.poll() is None:
                process.kill()
            stdout, stderr = process.communicate()
            raise subprocess.TimeoutExpired(command, timeout, output=stdout, stderr=stderr)
        try:
            stdout, stderr = process.communicate(timeout=min(0.1, remaining))
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        except subprocess.TimeoutExpired:
            continue
