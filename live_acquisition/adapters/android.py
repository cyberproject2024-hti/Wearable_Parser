from __future__ import annotations

import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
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
_COMPANION_APP_PACKAGES = {
    "com.coveiot.android.boat",
    "com.crrepa.band.dafit",
}

_SENSITIVE_ACQUISITION_NAMES = {
    "SMS.txt",
    "Call_Logs.txt",
    "Contacts.txt",
    "User_Accounts.txt",
    "Full_Notifications.txt",
    "Notification_History_Status.txt",
    "Bugreport.zip",
}

_ADB_ALLOWLIST = {
    "Devices.txt": {"kind": "host", "args": ("devices", "-l"), "timeout": 30},
    "Device_Properties.txt": {"kind": "shell", "command": "getprop", "timeout": 60},
    "User_Profiles.txt": {"kind": "shell", "command": "pm list users", "timeout": 60},
    "User_Events.txt": {"kind": "shell", "command": "logcat -b events -d", "timeout": 180},
    "Full_Notifications.txt": {"kind": "shell", "command": "dumpsys notification --noredact", "timeout": 180},
    "Notification_History_Status.txt": {"kind": "shell", "command": "settings get secure notification_history_enabled", "timeout": 60},
    "App_Usage.txt": {"kind": "shell", "command": "dumpsys usagestats", "timeout": 180},
    "Recent_Activities.txt": {"kind": "shell", "command": "dumpsys activity recents", "timeout": 180},
    "Running_Processes.txt": {"kind": "shell", "command": "dumpsys activity processes", "timeout": 180},
    "Application_Access_History.txt": {"kind": "shell", "command": "dumpsys appops", "timeout": 180},
    "Call_Logs.txt": {"kind": "shell", "command": "content query --uri content://call_log/calls", "timeout": 180},
    "SMS.txt": {"kind": "shell", "command": "content query --uri content://sms", "timeout": 180},
    "Contacts.txt": {"kind": "shell", "command": "content query --uri content://com.android.contacts/data", "timeout": 180},
    "WiFi_Information.txt": {"kind": "shell", "command": "dumpsys wifi", "timeout": 180},
    "IP_Addresses.txt": {"kind": "shell", "command": "ip addr", "timeout": 60},
    "Bluetooth_Information.txt": {"kind": "shell", "command": "dumpsys bluetooth_manager", "timeout": 180},
    "User_Accounts.txt": {"kind": "shell", "command": "dumpsys account", "timeout": 180},
    "All_Applications.txt": {"kind": "shell", "command": "pm list packages", "timeout": 60},
    "Third_Party_Applications.txt": {"kind": "shell", "command": "pm list packages -3", "timeout": 60},
    "Bugreport.zip": {"kind": "bugreport", "timeout": 300},
}

_PERMISSION_ERROR_MARKERS = (
    "permission denied",
    "not allowed",
    "security exception",
    "java.lang.securityexception",
    "exception:",
    "error:",
    "failed:",
    "access denied",
    "operation not permitted",
)


def _safe_relative_path(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("A relative output path is required.")
    if "\\" in value:
        raise ValueError("Output paths must use '/' separators.")
    if value.startswith("/") or PurePosixPath(value).is_absolute():
        raise ValueError("Absolute paths and '..' are not allowed.")
    if PureWindowsPath(value).is_absolute():
        raise ValueError("Absolute paths and '..' are not allowed.")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise ValueError("Absolute paths and '..' are not allowed.")
    if not path.parts:
        raise ValueError("A valid output path is required.")
    return path.as_posix()


def _permission_or_exception_output(output: str) -> str | None:
    lowered = output.lower()
    return next(
        (marker for marker in _PERMISSION_ERROR_MARKERS if marker in lowered),
        None,
    )


def _shell(
    device,
    audit: AcquisitionAuditLog,
    serial: str,
    command: str,
    timeout: float = 60,
) -> str:
    audit.command(command, platform="android", device_id=serial)
    return str(device.shell(command, timeout=timeout)).strip()


def discover(audit: AcquisitionAuditLog) -> list[DeviceInfo]:
    try:
        import adbutils
    except ImportError as error:
        raise RuntimeError(
            "Android acquisition requires the pinned adbutils dependency."
        ) from error

    audit.command("adbutils device_list", platform="android")
    try:
        devices = adbutils.adb.device_list()
    except Exception as error:
        raise RuntimeError(
            f"ADB discovery failed ({type(error).__name__}: {error}); "
            "install Android Platform Tools, "
            "ensure adb is available to this computer, start the ADB server with "
            "'adb start-server', and authorize this USB computer on the device."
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
) -> list[dict[str, object]]:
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
                        "kind": "pull",
                        "sensitive": False,
                        "default_checked": True,
                    }
                )
        for name, command in _ADB_ALLOWLIST.items():
            candidates.append(
                {
                    "name": f"ADB/{name}",
                    "remote_path": name,
                    "kind": command["kind"],
                    "sensitive": name in _SENSITIVE_ACQUISITION_NAMES,
                    "default_checked": False,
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

    try:
        for name in selected_names:
            _safe_relative_path(name)
    except ValueError as error:
        return AcquisitionResult(DeviceStatus.DENIED, str(error))

    allowed = {
        entry["name"]: entry
        for entry in list_exports(device_info, audit)
    }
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
            and (
                any(
                    hint in line.removeprefix("package:").strip().lower()
                    for hint in _COMPANION_APP_HINTS
                )
                or line.removeprefix("package:").strip().lower()
                in _COMPANION_APP_PACKAGES
            )
        }
    )
    app_data_access = {}
    command_failures = {}
    for package in companion_packages:
        if package not in _COMPANION_APP_PACKAGES:
            continue
        remote_path = f"/sdcard/Android/data/{package}"
        target_dir = output_dir / "AndroidData" / package
        try:
            pulled = device.sync.pull(remote_path, str(target_dir))
            if pulled and target_dir.exists():
                app_data_access[package] = "accessible"
            else:
                app_data_access[package] = "not accessible"
        except Exception as error:
            app_data_access[package] = f"not accessible ({type(error).__name__})"
        if target_dir.exists():
            for source in sorted(target_dir.rglob("*")):
                if not source.is_file():
                    continue
                relative = _safe_relative_path(source.relative_to(output_dir).as_posix())
                digest = hashlib.sha256(source.read_bytes()).hexdigest()
                hashes[relative] = digest
                audit.record(
                    "FILE_SHA256",
                    platform="android",
                    device_id=device_info.device_id,
                    file=relative,
                    sha256=digest,
                )
                copied.append(source)
    context = {
        "schema_version": 1,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "capture_scope": (
            "non-rooted Android device context and selected ADB and "
            "smartwatch companion-app evidence"
        ),
        "device": {
            "model": device_info.model,
            "os_version": device_info.os_version,
            "manufacturer": device_info.properties.get("ro.product.manufacturer"),
            "android_sdk": device_info.properties.get("ro.build.version.sdk"),
            "trusted": device_info.trusted,
            "rooted": device_info.rooted,
        },
        "smartwatch_companion_packages": companion_packages,
        "android_data_access": app_data_access,
        "adb_command_failures": command_failures,
        "limitations": [
            "Only package identifiers matching known companion-app names are retained.",
            "ADB command outputs are individually selected; sensitive account, message, call-log, notification, contact, and bug-report items are opt-in.",
            "User-visible vendor exports are included only when individually selected.",
        ],
    }
    context_path = output_dir / "android_smartwatch_context.json"
    context_path.write_text(
        json.dumps(context, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    digest = hashlib.sha256(context_path.read_bytes()).hexdigest()
    hashes[context_path.name] = digest
    audit.record(
        "FILE_SHA256",
        platform="android",
        device_id=device_info.device_id,
        file=context_path.name,
        sha256=digest,
    )
    copied.append(context_path)
    for name in selected_names:
        entry = allowed[name]
        if entry["kind"] == "pull":
            source = entry["remote_path"]
            relative = _safe_relative_path(name)
            target = output_dir / Path(*relative.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            audit.command(
                "adb sync pull",
                platform="android",
                device_id=device_info.device_id,
                source=source,
                destination=relative,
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
                        "metrics_source": (
                            "filtered device context, allowlisted ADB outputs, "
                            "and user-visible vendor exports"
                        ),
                        "smartwatch_companion_packages": companion_packages,
                    },
                )
            relative = _safe_relative_path(target.relative_to(output_dir).as_posix())
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            hashes[relative] = digest
            audit.record(
                "FILE_SHA256",
                platform="android",
                device_id=device_info.device_id,
                file=relative,
                sha256=digest,
            )
            copied.append(target)
            continue

        output_name = _safe_relative_path(name)
        target = output_dir / Path(*output_name.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        allowlist_entry = _ADB_ALLOWLIST[entry["remote_path"]]
        try:
            if allowlist_entry["kind"] == "shell":
                output = _shell(
                    device,
                    audit,
                    device_info.device_id,
                    allowlist_entry["command"],
                    timeout=allowlist_entry["timeout"],
                )
                marker = _permission_or_exception_output(output)
                if marker:
                    command_failures[output_name] = f"failed: {marker}"
                    audit.record(
                        "ADB_COMMAND_FAILED",
                        platform="android",
                        device_id=device_info.device_id,
                        command=allowlist_entry["command"],
                        output=marker,
                    )
                    target.write_text(
                        f"STATUS: FAILED\nERROR: {marker}\nOUTPUT:\n{output}\n",
                        encoding="utf-8",
                    )
                else:
                    target.write_text(output + "\n", encoding="utf-8")
            elif allowlist_entry["kind"] == "host":
                from adbutils._utils import adb_path

                audit.command(
                    "adb " + " ".join((" ".join(allowlist_entry["args"]),)),
                    platform="android",
                    device_id=device_info.device_id,
                )
                completed = subprocess.run(
                    [adb_path(), "-s", device_info.device_id, *allowlist_entry["args"]],
                    capture_output=True,
                    text=True,
                    timeout=allowlist_entry["timeout"],
                    check=False,
                )
                combined = "\n".join(
                    part for part in (completed.stdout, completed.stderr) if part
                ).strip()
                marker = _permission_or_exception_output(combined)
                if completed.returncode != 0 or marker:
                    command_failures[output_name] = (
                        f"failed: returncode {completed.returncode}"
                        if not marker
                        else f"failed: {marker}"
                    )
                    audit.record(
                        "ADB_COMMAND_FAILED",
                        platform="android",
                        device_id=device_info.device_id,
                        command="adb " + " ".join(allowlist_entry["args"]),
                        output=marker or combined,
                    )
                    target.write_text(
                        f"STATUS: FAILED\nERROR: {command_failures[output_name]}\nOUTPUT:\n{combined}\n",
                        encoding="utf-8",
                    )
                else:
                    target.write_text(combined + "\n", encoding="utf-8")
            elif allowlist_entry["kind"] == "bugreport":
                from adbutils._utils import adb_path

                audit.command(
                    "adb bugreport",
                    platform="android",
                    device_id=device_info.device_id,
                )
                completed = subprocess.run(
                    [adb_path(), "-s", device_info.device_id, "bugreport", str(target)],
                    capture_output=True,
                    timeout=allowlist_entry["timeout"],
                    check=False,
                )
                if completed.returncode != 0 or not target.is_file():
                    stderr = completed.stderr.decode("utf-8", errors="replace").strip()
                    marker = _permission_or_exception_output(stderr)
                    command_failures[output_name] = (
                        f"failed: {marker or f'returncode {completed.returncode}'}"
                    )
                    audit.record(
                        "ADB_COMMAND_FAILED",
                        platform="android",
                        device_id=device_info.device_id,
                        command="adb bugreport",
                        output=marker or stderr,
                    )
                    target.unlink(missing_ok=True)
                    target = target.with_name(target.name + ".failure.txt")
                    target.write_text(
                        f"STATUS: FAILED\nERROR: {command_failures[output_name]}\n",
                        encoding="utf-8",
                    )
        except Exception as error:
            command_failures[output_name] = f"failed: {type(error).__name__}"
            audit.record(
                "ADB_COMMAND_FAILED",
                platform="android",
                device_id=device_info.device_id,
                command=allowlist_entry.get("command", entry["kind"]),
                output=type(error).__name__,
            )
            target.unlink(missing_ok=True)
            target = target.with_name(target.name + ".failure.txt")
            target.write_text(
                f"STATUS: FAILED\nERROR: {type(error).__name__}\n",
                encoding="utf-8",
            )

        relative = _safe_relative_path(target.relative_to(output_dir).as_posix())
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        hashes[relative] = digest
        audit.record(
            "FILE_SHA256",
            platform="android",
            device_id=device_info.device_id,
            file=relative,
            sha256=digest,
        )
        copied.append(target)

    context["adb_command_failures"] = command_failures
    context_path = output_dir / "android_smartwatch_context.json"
    context_path.write_text(
        json.dumps(context, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    digest = hashlib.sha256(context_path.read_bytes()).hexdigest()
    hashes[context_path.name] = digest
    audit.record(
        "FILE_SHA256",
        platform="android",
        device_id=device_info.device_id,
        file=context_path.name,
        sha256=digest,
    )
    return AcquisitionResult(
        DeviceStatus.PARTIAL,
        "Filtered Android device context, selected ADB outputs, and public vendor exports acquired. App-private health databases were not accessed.",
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
            "metrics_source": (
                "filtered device context, allowlisted ADB outputs, "
                "and user-visible vendor exports"
            ),
            "smartwatch_companion_packages": companion_packages,
            "android_data_access": app_data_access,
            "adb_command_failures": command_failures,
            "private_health_data": "not acquired",
        },
    )
