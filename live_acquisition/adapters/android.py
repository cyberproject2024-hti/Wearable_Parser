from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Sequence

from ..audit import AcquisitionAuditLog
from ..models import AcquisitionResult, DeviceInfo, DevicePlatform, DeviceStatus

_EXPORT_SUFFIXES = {".csv", ".db", ".fit", ".gpx", ".json", ".sqlite", ".tcx", ".xml", ".zip"}
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._ -]{1,180}$")
_COMPANION_APP_HINTS = (
    "fitbit",
    "garmin",
    "healthconnect",
    "healthdata",
    "hm.health",
    "hmwatchmanager",
    "huawei.health",
    "mi.fitness",
    "oneplus.health",
    "samsung.android.app.shealth",
    "samsung.android.app.watchmanager",
    "shealth",
    "xiaomi.wearable",
    "zepp",
)


def _shell(device, audit: AcquisitionAuditLog, serial: str, command: str) -> str:
    audit.command(command, platform="android", device_id=serial)
    return str(device.shell(command, timeout=10)).strip()


def discover(audit: AcquisitionAuditLog) -> list[DeviceInfo]:
    try:
        import adbutils
    except ImportError as error:
        raise RuntimeError(
            "Android acquisition requires the pinned adbutils dependency."
        ) from error

    audit.command("adbutils device_list", platform="android")
    try:
        devices = adbutils.adb.device_list(timeout=5)
    except Exception as error:
        raise RuntimeError(
            f"ADB discovery failed ({type(error).__name__}); check the local ADB server and USB debugging authorization."
        ) from error
    found = []
    for device in devices:
        serial = str(device.serial)
        properties = {}
        try:
            for key in (
                "ro.product.model",
                "ro.product.manufacturer",
                "ro.build.version.release",
                "ro.build.version.sdk",
                "ro.boot.flash.locked",
            ):
                value = _shell(device, audit, serial, f"getprop {key}")
                properties[key] = value
            uid = _shell(device, audit, serial, "id -u")
            trust_output = _shell(device, audit, serial, "dumpsys trust")
        except Exception as error:
            found.append(
                DeviceInfo(
                    device_id=serial,
                    platform=DevicePlatform.ANDROID,
                    connected=True,
                    trusted=False,
                    rooted=None,
                    properties={"inspection_error": type(error).__name__},
                )
            )
            continue
        locked_match = re.search(
            r"(?:mDeviceLocked|deviceLocked)\s*[=:]\s*(true|false)",
            trust_output,
            flags=re.IGNORECASE,
        )
        model = properties["ro.product.model"] or "unknown"
        properties["adb_authorized"] = True
        properties["bootloader_locked"] = properties["ro.boot.flash.locked"] == "1"
        properties["wearable_device_detected"] = bool(
            re.search(r"watch", model, re.IGNORECASE)
            or re.match(r"SM-R\d+", model, re.IGNORECASE)
        )
        found.append(
            DeviceInfo(
                device_id=serial,
                platform=DevicePlatform.ANDROID,
                model=model,
                os_version=properties["ro.build.version.release"] or "unknown",
                trusted=True,
                locked=(
                    locked_match.group(1).lower() == "true"
                    if locked_match
                    else None
                ),
                rooted=uid == "0",
                properties=properties,
            )
        )
    return found


def list_exports(
    device_info: DeviceInfo, audit: AcquisitionAuditLog
) -> list[dict[str, str]]:
    try:
        import adbutils
    except ImportError as error:
        raise RuntimeError(
            "Android acquisition requires the pinned adbutils dependency."
        ) from error

    candidates = []
    try:
        audit.command(
            "adbutils select device",
            platform="android",
            device_id=device_info.device_id,
        )
        device = adbutils.adb.device(serial=device_info.device_id)
        for folder in ("/sdcard/Download", "/sdcard/Documents"):
            output = _shell(
                device,
                audit,
                device_info.device_id,
                f"find {folder} -maxdepth 1 -type f",
            )
            for raw_path in output.splitlines():
                path_text = raw_path.strip()
                name = PurePosixPath(path_text).name
                if (
                    not path_text.startswith(f"{folder}/")
                    or PurePosixPath(path_text).parent.as_posix() != folder
                    or name in {"", ".", ".."}
                    or not _SAFE_NAME.fullmatch(name)
                    or PurePosixPath(name).suffix.lower() not in _EXPORT_SUFFIXES
                ):
                    continue
                candidates.append(
                    {
                        "name": f"{PurePosixPath(folder).name}/{name}",
                        "remote_path": path_text,
                    }
                )
    except Exception as error:
        raise RuntimeError(
            f"Android export inspection failed ({type(error).__name__}); check USB debugging access."
        ) from error
    return candidates


def acquire_exports(
    device_info: DeviceInfo,
    destination: str | Path,
    selected_names: Sequence[str],
    audit: AcquisitionAuditLog,
) -> AcquisitionResult:
    try:
        import adbutils
    except ImportError as error:
        raise RuntimeError(
            "Android acquisition requires the pinned adbutils dependency."
        ) from error

    allowed = {entry["name"]: entry["remote_path"] for entry in list_exports(device_info, audit)}
    if any(name not in allowed for name in selected_names):
        return AcquisitionResult(
            DeviceStatus.DENIED,
            "A selected export is no longer present in the approved export list.",
        )

    try:
        audit.command(
            "adbutils select device",
            platform="android",
            device_id=device_info.device_id,
        )
        device = adbutils.adb.device(serial=device_info.device_id)
    except Exception as error:
        return AcquisitionResult(
            DeviceStatus.DISCONNECTED,
            f"Android device could not be selected ({type(error).__name__}).",
            partial=True,
        )
    output_dir = Path(destination)
    output_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    hashes = {}
    try:
        package_output = _shell(
            device, audit, device_info.device_id, "pm list packages -3"
        )
    except Exception as error:
        raise RuntimeError(
            f"Android companion-app inventory failed ({type(error).__name__})."
        ) from error
    companion_packages = sorted(
        {
            line.removeprefix("package:").strip()
            for line in package_output.splitlines()
            if line.strip().startswith("package:")
            and any(
                hint in line.removeprefix("package:").strip().lower()
                for hint in _COMPANION_APP_HINTS
            )
        }
    )
    context = {
        "schema_version": 1,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "capture_scope": "non-rooted Android device context for smartwatch companion-app evidence",
        "device": {
            "model": device_info.model,
            "os_version": device_info.os_version,
            "manufacturer": device_info.properties.get("ro.product.manufacturer"),
            "android_sdk": device_info.properties.get("ro.build.version.sdk"),
            "trusted": device_info.trusted,
            "rooted": device_info.rooted,
        },
        "smartwatch_companion_packages": companion_packages,
        "limitations": [
            "Only package identifiers matching known companion-app names are retained.",
            "No app-private databases, account content, messages, call logs, notifications, usage history, or bug report are collected.",
            "User-visible vendor exports are included only when individually selected.",
        ],
    }
    context_path = output_dir / "android_smartwatch_context.json"
    context_path.write_text(
        json.dumps(context, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    copied.append(context_path)
    digest = hashlib.sha256(context_path.read_bytes()).hexdigest()
    hashes[context_path.name] = digest
    audit.record(
        "FILE_SHA256",
        platform="android",
        device_id=device_info.device_id,
        file=context_path.name,
        sha256=digest,
    )
    for name in selected_names:
        source = allowed[name]
        target = output_dir / name.replace("/", "__")
        audit.command(
            "adb sync pull",
            platform="android",
            device_id=device_info.device_id,
            source=source,
            destination=target.name,
        )
        try:
            device.sync.pull(source, str(target))
        except Exception as error:
            if target.exists():
                target.unlink()
            return AcquisitionResult(
                DeviceStatus.DISCONNECTED,
                f"Android transfer stopped ({type(error).__name__}); {len(copied)} file(s) were acquired before interruption.",
                files=tuple(copied),
                sha256=hashes,
                partial=True,
                details={
                    "model": device_info.model,
                    "os_version": device_info.os_version,
                    "metrics_source": "filtered device context and user-visible vendor exports",
                    "smartwatch_companion_packages": companion_packages,
                },
            )
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        hashes[target.name] = digest.hexdigest()
        audit.record(
            "FILE_SHA256",
            platform="android",
            device_id=device_info.device_id,
            file=target.name,
            sha256=hashes[target.name],
        )
        copied.append(target)
    return AcquisitionResult(
        DeviceStatus.PARTIAL,
        "Filtered Android device context and selected public vendor exports acquired. App-private health databases were not accessed.",
        files=tuple(copied),
        sha256=hashes,
        partial=True,
        details={
            "model": device_info.model,
            "os_version": device_info.os_version,
            "trusted": device_info.trusted,
            "locked": device_info.locked,
            "rooted": device_info.rooted,
            "wearable_os_version": device_info.wearable_os_version,
            "metrics_source": "filtered device context and user-visible vendor exports",
            "smartwatch_companion_packages": companion_packages,
            "private_health_data": "not acquired",
        },
    )
