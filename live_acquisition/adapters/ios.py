from __future__ import annotations

import asyncio
import hashlib
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from ..audit import AcquisitionAuditLog
from ..models import AcquisitionResult, DeviceInfo, DevicePlatform, DeviceStatus


def _bool_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.lower() in {"true", "1", "yes"}:
            return True
        if value.lower() in {"false", "0", "no"}:
            return False
    return None


def _chip_for_model(product_type: str) -> str | None:
    match = re.fullmatch(r"iPhone(\d+),\d+", product_type)
    if not match:
        return None
    generation = int(match.group(1))
    if generation <= 6:
        return None
    if generation == 8:
        return "A9"
    if generation == 9:
        return "A10"
    if generation == 10:
        return "A11"
    if generation == 11:
        return "A12"
    if generation == 12:
        return "A13"
    if generation == 13:
        return "A14"
    if generation == 14:
        return "A15"
    if generation == 15:
        return "A16"
    if generation >= 16:
        return "A17+"
    return None


async def _discover() -> list[DeviceInfo]:
    from pymobiledevice3 import usbmux
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service

    devices = await usbmux.list_devices()
    found = []
    for mux_device in devices:
        device_id = str(mux_device.serial)
        if not mux_device.is_usb:
            continue
        try:
            async with await create_using_usbmux(serial=device_id) as lockdown:
                values = lockdown.all_values
                async with Mobilebackup2Service(lockdown) as backup_service:
                    backup_encryption = await backup_service.get_will_encrypt()
        except Exception as error:
            if type(error).__name__ in {
                "NotPairedError",
                "UserDeniedPairingError",
                "PairingDialogResponsePendingError",
                "PasswordRequiredError",
            }:
                found.append(
                    DeviceInfo(
                        device_id=device_id,
                        platform=DevicePlatform.IOS,
                        connected=True,
                        trusted=False,
                        properties={"connection_error": type(error).__name__},
                    )
                )
                continue
            raise

        model = str(values.get("ProductType") or "unknown")
        os_version = str(values.get("ProductVersion") or "unknown")
        properties = {
            "device_name": values.get("DeviceName"),
            "product_type": model,
            "chip": _chip_for_model(model),
            "backup_encryption": backup_encryption,
        }
        found.append(
            DeviceInfo(
                device_id=device_id,
                platform=DevicePlatform.IOS,
                model=model,
                os_version=os_version,
                trusted=True,
                locked=_bool_or_none(
                    values.get("DeviceIsLocked", values.get("DeviceLocked"))
                ),
                jailbroken=_bool_or_none(values.get("IsJailbroken")),
                properties=properties,
            )
        )
    return found


def discover(audit: AcquisitionAuditLog) -> list[DeviceInfo]:
    audit.command(
        "pymobiledevice3 usbmux list / lockdown read-only device info",
        platform="ios",
    )
    try:
        return asyncio.run(_discover())
    except RuntimeError as error:
        if "asyncio.run() cannot be called" in str(error):
            raise RuntimeError(
                "iOS discovery requires a worker thread with its own event loop."
            ) from error
        raise RuntimeError(
            f"iPhone discovery failed ({type(error).__name__}); check USB, trust, and permissions."
        ) from error
    except Exception as error:
        raise RuntimeError(
            f"iPhone discovery failed ({type(error).__name__}); check USB, trust, and permissions."
        ) from error


async def _encrypted_backup(
    device_info: DeviceInfo,
    destination: Path,
    password: str,
    audit: AcquisitionAuditLog,
) -> AcquisitionResult:
    from iphone_backup_decrypt import EncryptedBackup
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service

    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wearable-ios-backup-") as backup_root:
        backup_dir = Path(backup_root)
        async with await create_using_usbmux(
            serial=device_info.device_id
        ) as lockdown:
            async with Mobilebackup2Service(lockdown) as backup_service:
                if not await backup_service.get_will_encrypt():
                    return AcquisitionResult(
                        DeviceStatus.UNSUPPORTED,
                        "Encrypted iPhone backup is not enabled. This tool will not change backup settings; enable encryption through Finder/Apple Devices and retry.",
                    )

                def health_files_only(entry) -> bool:
                    return "health" in str(entry.domain or "").lower() or (
                        "health" in str(entry.relative_path or "").lower()
                    )

                audit.command(
                    "Mobilebackup2Service.backup(full=True, health-only, encrypted)",
                    platform="ios",
                    device_id=device_info.device_id,
                )
                await backup_service.backup(
                    full=True,
                    backup_directory=backup_root,
                    filter_callback=health_files_only,
                    patch_manifest=True,
                    password=password,
                )

        device_backup = backup_dir / device_info.device_id
        if not (device_backup / "Manifest.plist").is_file():
            return AcquisitionResult(
                DeviceStatus.PARTIAL,
                "The iPhone disconnected or the backup did not produce its manifest.",
                partial=True,
            )

        decryptor = EncryptedBackup(
            backup_directory=str(device_backup),
            passphrase=password,
        )
        try:
            decryptor.test_decryption()
            extracted_dir = backup_dir / "decrypted-health"
            extracted_dir.mkdir()
            count = decryptor.extract_files(
                relative_paths_like="%health%",
                output_folder=str(extracted_dir),
                preserve_folders=True,
                domain_subfolders=True,
            )
        finally:
            decryptor._cleanup()

        preserved = []
        hashes = {}
        for index, source in enumerate(sorted(device_backup.rglob("*"))):
            if not source.is_file():
                continue
            safe_name = (
                source.name
                if re.fullmatch(r"[A-Za-z0-9._-]{1,120}", source.name)
                else hashlib.sha256(source.name.encode("utf-8")).hexdigest() + ".bin"
            )
            target = destination / f"ios_backup_{index:05d}_{safe_name}"
            shutil.copy2(source, target)
            preserved.append(target)
        for index, source in enumerate(sorted((backup_dir / "decrypted-health").rglob("*"))):
            if not source.is_file():
                continue
            safe_name = (
                source.name
                if re.fullmatch(r"[A-Za-z0-9._-]{1,120}", source.name)
                else hashlib.sha256(source.name.encode("utf-8")).hexdigest() + ".bin"
            )
            target = destination / f"ios_health_{index:05d}_{safe_name}"
            shutil.copy2(source, target)
            preserved.append(target)
        for path in preserved:
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(block)
            hashes[path.name] = digest.hexdigest()
            audit.record(
                "FILE_SHA256",
                platform="ios",
                device_id=device_info.device_id,
                file=path.name,
                sha256=hashes[path.name],
            )
        status = DeviceStatus.PARTIAL if count == 0 else DeviceStatus.READY
        return AcquisitionResult(
            status,
            (
                "Encrypted logical backup preserved; no matching Health database files were found."
                if count == 0
                else f"Encrypted logical backup and {count} decrypted Health file(s) acquired."
            ),
            files=tuple(preserved),
            sha256=hashes,
            partial=count == 0,
            details={
                "device_id": device_info.device_id,
                "model": device_info.model,
                "os_version": device_info.os_version,
                "trusted": device_info.trusted,
                "locked": device_info.locked,
                "jailbroken": device_info.jailbroken,
                "backup_encrypted": True,
                "health_files_extracted": count,
                "apple_watch_data": "only data already synced to this iPhone",
            },
        )


def acquire_encrypted_backup(
    device_info: DeviceInfo,
    destination: str | Path,
    password: str,
    audit: AcquisitionAuditLog,
) -> AcquisitionResult:
    if not password:
        return AcquisitionResult(
            DeviceStatus.DENIED,
            "A local backup password is required; no password was received.",
        )
    try:
        return asyncio.run(
            _encrypted_backup(device_info, Path(destination), password, audit)
        )
    except Exception as error:
        name = type(error).__name__
        if name in {"IncorrectPassphraseError", "InvalidBackupPasswordError"}:
            return AcquisitionResult(
                DeviceStatus.DENIED,
                "The encrypted backup password was rejected. The password was not logged.",
            )
        if name in {
            "ConnectionTerminatedError",
            "ConnectionFailedError",
            "DeviceNotFoundError",
            "NotConnectedError",
        }:
            return AcquisitionResult(
                DeviceStatus.DISCONNECTED,
                "The iPhone disconnected during acquisition.",
                partial=True,
            )
        if name in {"UserDeniedPairingError", "NotPairedError"}:
            return AcquisitionResult(
                DeviceStatus.DENIED,
                "The iPhone did not grant or has not granted trust to this computer.",
            )
        raise RuntimeError(
            f"iPhone acquisition failed ({name}); the backup password was not logged."
        ) from error
