from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Sequence
import uuid

from ..audit import AcquisitionAuditLog
from ..manifest import build_manifest
from ..models import AcquisitionResult, DeviceInfo, DevicePlatform, DeviceStatus

_EXPORT_SUFFIXES = {
    ".csv",
    ".db",
    ".fit",
    ".gpx",
    ".json",
    ".log",
    ".sqlite",
    ".tcx",
    ".xml",
    ".zip",
}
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
    "Device_Properties.txt",
    "Third_Party_Applications.txt",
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


def _remote_file_metadata(
    device, audit: AcquisitionAuditLog, serial: str, remote_path: str
) -> dict[str, str | None]:
    metadata: dict[str, str | None] = {
        "device_sha256": None,
        "device_mtime_utc": None,
        "device_hash_status": "unavailable",
        "device_mtime_status": "unavailable",
    }
    quoted_path = shlex.quote(remote_path)
    try:
        output = _shell(
            device, audit, serial, f"sha256sum {quoted_path}", timeout=60
        )
        match = re.match(r"^([0-9a-fA-F]{64})\s", output)
        if match:
            metadata["device_sha256"] = match.group(1).lower()
            metadata["device_hash_status"] = "available"
        elif output:
            metadata["device_hash_status"] = "unsupported_or_unreadable"
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        metadata["device_hash_status"] = f"unavailable:{type(error).__name__}"
    try:
        output = _shell(
            device, audit, serial, f"stat -c %Y {quoted_path}", timeout=30
        )
        if output.isdigit():
            metadata["device_mtime_utc"] = datetime.fromtimestamp(
                int(output), timezone.utc
            ).isoformat()
            metadata["device_mtime_status"] = "available"
        elif output:
            metadata["device_mtime_status"] = "unsupported_or_unreadable"
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        metadata["device_mtime_status"] = f"unavailable:{type(error).__name__}"
    return metadata


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _package_preflight(
    device, audit: AcquisitionAuditLog, serial: str, package: str
) -> dict[str, object]:
    output = _shell(
        device,
        audit,
        serial,
        f"dumpsys package {shlex.quote(package)}",
        timeout=60,
    )
    version_match = re.search(r"\bversionName=([^\s]+)", output)
    debuggable = bool(re.search(r"\bDEBUGGABLE\b", output))
    result: dict[str, object] = {
        "package": package,
        "version": version_match.group(1) if version_match else "unavailable",
        "debuggable": debuggable,
        "granted_health_permissions": sorted(
            {
                match.group(1)
                for match in re.finditer(
                    r"(android\.permission\.health\.[A-Za-z0-9_]+)\s*:\s*granted=true",
                    output,
                    flags=re.IGNORECASE,
                )
            }
        ),
        "run_as_preflight": "not_attempted",
    }
    if debuggable:
        try:
            result["run_as_preflight"] = _shell(
                device,
                audit,
                serial,
                f"run-as {shlex.quote(package)} id",
                timeout=30,
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            result["run_as_preflight"] = f"failed:{type(error).__name__}"
    return result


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
    device_info: DeviceInfo,
    audit: AcquisitionAuditLog,
    *,
    include_vendor_exports: bool = False,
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
        if include_vendor_exports:
            for folder in ("/sdcard/Download", "/sdcard/Documents"):
                output = _shell(
                    device,
                    audit,
                    device_info.device_id,
                    f"find {shlex.quote(folder)} -type f",
                    timeout=120,
                )
                listing_marker = _permission_or_exception_output(output)
                if listing_marker:
                    audit.record(
                        "EXPORT_LISTING_FAILED",
                        platform="android",
                        device_id=device_info.device_id,
                        directory=folder,
                        output=listing_marker,
                    )
                for raw_path in output.splitlines():
                    path_text = raw_path.strip()
                    if not path_text.startswith(f"{folder}/"):
                        continue
                    relative = path_text[len(folder) + 1 :]
                    parts = PurePosixPath(relative).parts
                    if (
                        not parts
                        or any(not _SAFE_NAME.fullmatch(part) for part in parts)
                        or any(part in {"", ".", ".."} for part in parts)
                        or PurePosixPath(parts[-1]).suffix.lower()
                        not in _EXPORT_SUFFIXES
                    ):
                        continue
                    candidates.append(
                        {
                            "name": (
                                f"{PurePosixPath(folder).name}/"
                                f"{PurePosixPath(relative).as_posix()}"
                            ),
                            "remote_path": path_text,
                            "kind": "pull",
                            "sensitive": False,
                            "default_checked": True,
                            "acquisition_method": "user_export",
                        }
                    )
        for name, command in _ADB_ALLOWLIST.items():
            candidates.append(
                {
                    "name": f"ADB/{name}",
                    "display_name": (
                        "ADB/Device_Properties.txt (full getprop property dump)"
                        if name == "Device_Properties.txt"
                        else f"ADB/{name}"
                    ),
                    "remote_path": name,
                    "kind": command["kind"],
                    "sensitive": name in _SENSITIVE_ACQUISITION_NAMES,
                    "default_checked": False,
                    "acquisition_method": {
                        "bugreport": "bugreport",
                        "host": "adb_host",
                        "shell": "adb_shell",
                    }[str(command["kind"])],
                }
            )
        try:
            snoop_output = _shell(
                device,
                audit,
                device_info.device_id,
                "find /sdcard -maxdepth 1 -type f -name btsnoop_hci.log",
                timeout=30,
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            snoop_output = ""
            audit.record(
                "BLUETOOTH_SNOOP_DISCOVERY_FAILED",
                platform="android",
                device_id=device_info.device_id,
                error=type(error).__name__,
            )
        if "/sdcard/btsnoop_hci.log" in snoop_output.splitlines():
            candidates.append(
                {
                    "name": "ADB/Bluetooth_Snoop.log",
                    "display_name": (
                        "ADB/Bluetooth HCI snoop log (opt-in; communications metadata)"
                    ),
                    "remote_path": "/sdcard/btsnoop_hci.log",
                    "kind": "pull",
                    "sensitive": True,
                    "default_checked": False,
                    "acquisition_method": "user_export",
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
    *,
    include_device_context: bool = True,
    include_vendor_exports: bool = False,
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
        for entry in list_exports(
            device_info, audit, include_vendor_exports=include_vendor_exports
        )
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
    file_records: list[dict[str, object]] = []
    acquisition_id = uuid.uuid4().hex[:12]

    def record_output(
        path: Path,
        acquisition_method: str,
        source_path: str,
        remote_metadata: dict[str, str | None] | None = None,
        description: str | None = None,
    ) -> str:
        relative = _safe_relative_path(path.relative_to(output_dir).as_posix())
        digest = _sha256_file(path)
        hashes[relative] = digest
        metadata = remote_metadata or {}
        device_digest = metadata.get("device_sha256")
        file_record: dict[str, object] = {
            "path": relative,
            "source_path": source_path,
            "acquisition_method": acquisition_method,
            "bytes": path.stat().st_size,
            "sha256_host": digest,
            "sha256_intake": digest,
            "device_sha256": metadata.get("device_sha256") or "NOT_AVAILABLE",
            "device_mtime_utc": metadata.get("device_mtime_utc") or "NOT_AVAILABLE",
            "device_hash_status": metadata.get(
                "device_hash_status", "not_applicable"
            ),
            "device_mtime_status": metadata.get(
                "device_mtime_status", "not_applicable"
            ),
        }
        if description:
            file_record["description"] = description
        if device_digest:
            file_record["device_host_hash_match"] = device_digest == digest
            if device_digest != digest:
                audit.record(
                    "DEVICE_HOST_HASH_MISMATCH",
                    platform="android",
                    device_id=device_info.device_id,
                    file=relative,
                    device_sha256=device_digest,
                    host_sha256=digest,
                )
        else:
            file_record["device_host_hash_match"] = "NOT_AVAILABLE"
        file_records.append(file_record)
        audit.record(
            "FILE_SHA256",
            platform="android",
            device_id=device_info.device_id,
            file=relative,
            sha256=digest,
            bytes=path.stat().st_size,
            acquisition_method=acquisition_method,
            source_path=source_path,
        )
        copied.append(path)
        return relative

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
    companion_preflight = []
    for package in companion_packages:
        try:
            companion_preflight.append(
                _package_preflight(device, audit, device_info.device_id, package)
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            companion_preflight.append(
                {
                    "package": package,
                    "version": "unavailable",
                    "debuggable": "unavailable",
                    "run_as_preflight": "not_attempted",
                    "preflight_error": type(error).__name__,
                }
            )

    app_data_access: dict[str, dict[str, str]] = {}
    command_failures = {}
    for package in companion_packages:
        package_access: dict[str, str] = {}
        for area, remote_root, output_area in (
            ("data", f"/sdcard/Android/data/{package}", "AndroidData"),
            ("media", f"/sdcard/Android/media/{package}", "AndroidMedia"),
        ):
            listing_output = ""
            try:
                listing_output = _shell(
                    device,
                    audit,
                    device_info.device_id,
                    f"find {shlex.quote(remote_root)} -type f",
                    timeout=120,
                )
                listed_paths = [
                    path.strip()
                    for path in listing_output.splitlines()
                    if path.strip().startswith(f"{remote_root}/")
                ]
                listing_error = (
                    "unavailable"
                    if _permission_or_exception_output(listing_output)
                    else None
                )
                if listing_error:
                    command_failures[f"listing:{package}:{area}"] = listing_error
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                listed_paths = []
                listing_error = f"failed:{type(error).__name__}"
                command_failures[f"listing:{package}:{area}"] = listing_error
            listing_path = (
                output_dir
                / "DeviceListings"
                / f"{package}_{area}_files.json"
            )
            listing_path.parent.mkdir(parents=True, exist_ok=True)
            listing_path.write_text(
                json.dumps(
                    {
                        "package": package,
                        "area": area,
                        "remote_root": remote_root,
                        "status": listing_error or "listed",
                        "error": listing_output if listing_error else None,
                        "files": listed_paths,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
            record_output(
                listing_path,
                "device_listing",
                f"find {remote_root} -type f",
            )

            if package not in _COMPANION_APP_PACKAGES:
                package_access[area] = "listed_only"
                continue
            target_dir = output_dir / output_area / package
            try:
                audit.command(
                    "adb sync pull",
                    platform="android",
                    device_id=device_info.device_id,
                    source=remote_root,
                    destination=_safe_relative_path(
                        target_dir.relative_to(output_dir).as_posix()
                    ),
                )
                pulled = device.sync.pull(remote_root, str(target_dir))
                package_access[area] = (
                    "accessible"
                    if target_dir.exists()
                    and (pulled or any(target_dir.rglob("*")))
                    else "not accessible"
                )
                if package_access[area] == "not accessible":
                    command_failures[f"pull:{package}:{area}"] = package_access[area]
                    audit.record(
                        "ADB_TRANSFER_FAILED",
                        platform="android",
                        device_id=device_info.device_id,
                        source=remote_root,
                        error="not accessible",
                    )
            except Exception as error:
                package_access[area] = f"not accessible ({type(error).__name__})"
                command_failures[f"pull:{package}:{area}"] = package_access[area]
                audit.record(
                    "ADB_TRANSFER_FAILED",
                    platform="android",
                    device_id=device_info.device_id,
                    source=remote_root,
                    error=type(error).__name__,
                )
            if target_dir.exists():
                for source in sorted(target_dir.rglob("*")):
                    if not source.is_file():
                        continue
                    relative_source = source.relative_to(target_dir).as_posix()
                    remote_source = f"{remote_root}/{relative_source}"
                    metadata = _remote_file_metadata(
                        device, audit, device_info.device_id, remote_source
                    )
                    record_output(source, "adb_pull", remote_source, metadata)
        app_data_access[package] = package_access

    transfer_error = None
    for name in selected_names:
        entry = allowed[name]
        if entry["kind"] == "pull":
            source = entry["remote_path"]
            relative = _safe_relative_path(name)
            target = output_dir / Path(*relative.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            remote_metadata = _remote_file_metadata(
                device, audit, device_info.device_id, str(source)
            )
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
                transfer_error = (
                    f"Android transfer stopped ({type(error).__name__})."
                )
                command_failures[relative] = transfer_error
                audit.record(
                    "ADB_TRANSFER_FAILED",
                    platform="android",
                    device_id=device_info.device_id,
                    source=source,
                    error=type(error).__name__,
                )
                break
            metadata = {
                **remote_metadata,
                "device_hash_status": remote_metadata["device_hash_status"],
            }
            record_output(
                target,
                str(entry.get("acquisition_method", "user_export")),
                str(source),
                metadata,
            )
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

        record_output(
            target,
            str(entry.get("acquisition_method", "adb_shell")),
            str(allowlist_entry.get("command", entry["remote_path"])),
            description=(
                "Full Android property dump produced by getprop."
                if entry["remote_path"] == "Device_Properties.txt"
                else None
            ),
        )

    if include_device_context:
        context = {
            "schema_version": 1,
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "capture_scope": (
                "Non-rooted Android device context and selected ADB and "
                "smartwatch companion-app evidence."
            ),
            "device": {
                "model": device_info.model,
                "os_version": device_info.os_version,
                "manufacturer": device_info.properties.get(
                    "ro.product.manufacturer"
                ),
                "android_sdk": device_info.properties.get("ro.build.version.sdk"),
                "trusted": device_info.trusted,
                "locked": device_info.locked,
                "rooted": device_info.rooted,
                "adb_authorized": device_info.properties.get("adb_authorized"),
                "bootloader_locked": device_info.properties.get(
                    "bootloader_locked"
                ),
            },
            "smartwatch_companion_packages": companion_preflight,
            "android_data_access": app_data_access,
            "adb_command_failures": command_failures,
            "limitations": [
                "This context lists known companion apps, not every installed application.",
                "The full third-party application list is included only when ADB/Third_Party_Applications.txt is selected.",
                "Device_Properties.txt is a full getprop dump when selected.",
                "ADB command outputs are individually selected; sensitive account, message, call-log, notification, contact, and bug-report items are opt-in.",
                "User-visible Download and Documents exports are inspected only when the examiner opts in, then selected files are acquired.",
                "App-private databases are not accessed; run-as is only checked for packages reported as debuggable.",
                "Health Connect permissions are recorded when exposed by package diagnostics; the private Health Connect datastore is not read by this ADB workflow.",
            ],
        }
        context_path = output_dir / "android_smartwatch_context.json"
        context_path.write_text(
            json.dumps(context, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        record_output(
            context_path,
            "device_context",
            "read-only ADB device and companion-app preflight",
        )

    manifest, digest = build_manifest(
        acquisition_id=acquisition_id,
        acquisition_method="live_adb",
        package_path=f"intake/LIVE_{acquisition_id}",
        device={
            "device_id": device_info.device_id,
            "model": device_info.model,
            "os_version": device_info.os_version,
            "manufacturer": device_info.properties.get("ro.product.manufacturer"),
            "android_sdk": device_info.properties.get("ro.build.version.sdk"),
            "trusted": device_info.trusted,
            "locked": device_info.locked,
            "rooted": device_info.rooted,
            "properties": device_info.properties,
            "companion_apps": companion_preflight,
        },
        selected_options={
            "selected_exports": list(selected_names),
            "include_device_context": include_device_context,
            "include_vendor_exports": include_vendor_exports,
        },
        files=file_records,
        limitations=(
            "Only read-only ADB commands and user-visible export locations are used.",
            "App-private storage is not accessed.",
        ),
    )
    if transfer_error:
        return AcquisitionResult(
            DeviceStatus.DISCONNECTED,
            f"{transfer_error} {len(copied)} file(s) were acquired before interruption.",
            files=tuple(copied),
            sha256=hashes,
            partial=True,
            details={
                "acquisition_id": acquisition_id,
                "model": device_info.model,
                "os_version": device_info.os_version,
                "smartwatch_companion_packages": companion_packages,
                "companion_preflight": companion_preflight,
                "android_data_access": app_data_access,
                "adb_command_failures": command_failures,
                "acquisition_manifest": manifest,
                "manifest_sha256": digest,
            },
        )
    return AcquisitionResult(
        DeviceStatus.PARTIAL,
        "Selected Android evidence acquired using read-only ADB; app-private health databases were not accessed.",
        files=tuple(copied),
        sha256=hashes,
        partial=True,
        details={
            "acquisition_id": acquisition_id,
            "model": device_info.model,
            "os_version": device_info.os_version,
            "trusted": device_info.trusted,
            "locked": device_info.locked,
            "rooted": device_info.rooted,
            "wearable_os_version": device_info.wearable_os_version,
            "metrics_source": (
                "selected read-only ADB outputs, companion-app public listings, "
                "and opted-in user-visible vendor exports"
            ),
            "smartwatch_companion_packages": companion_packages,
            "companion_preflight": companion_preflight,
            "android_data_access": app_data_access,
            "adb_command_failures": command_failures,
            "private_health_data": "not acquired",
            "acquisition_manifest": manifest,
            "manifest_sha256": digest,
        },
    )
