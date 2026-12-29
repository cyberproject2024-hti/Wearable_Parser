from __future__ import annotations

import re
from dataclasses import dataclass

from .models import DeviceInfo, DevicePlatform, DeviceStatus

_VERSION_RE = re.compile(r"^\s*(\d+(?:\.\d+)*)")


@dataclass(frozen=True)
class DeviceAssessment:
    status: DeviceStatus
    can_acquire: tuple[str, ...]
    cannot_acquire: tuple[str, ...]
    reason: str = ""


def version_tuple(value: str) -> tuple[int, ...] | None:
    match = _VERSION_RE.match(value)
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _at_most(value: tuple[int, ...], limit: tuple[int, ...]) -> bool:
    width = max(len(value), len(limit))
    return value + (0,) * (width - len(value)) <= limit + (0,) * (width - len(limit))


def _in_ios_jailbreak_range(chip: str, version: tuple[int, ...]) -> bool | None:
    if chip in {"A8", "A9", "A10", "A11"}:
        return None
    if chip in {"A12", "A13"}:
        return _at_most((15, 0), version) and (
            _at_most(version, (18, 7, 1))
            or _at_most((26, 0), version) and _at_most(version, (26, 0, 1))
        )
    chip_match = re.fullmatch(r"A(\d+)\+?", chip)
    if chip_match and int(chip_match.group(1)) >= 14:
        return _at_most((15, 0), version) and _at_most(version, (17, 3, 1))
    return False


def assess_device(device: DeviceInfo) -> DeviceAssessment:
    cannot = [
        "Direct smartwatch extraction is unsupported; Apple Watch data is limited to data synced to its iPhone."
    ]
    if not device.connected:
        return DeviceAssessment(
            DeviceStatus.DISCONNECTED, (), tuple(cannot), "Device disconnected."
        )
    if device.trusted is False:
        return DeviceAssessment(
            DeviceStatus.DENIED, (), tuple(cannot), "Device trust or USB debugging was denied."
        )

    version = version_tuple(device.os_version)
    if device.platform == DevicePlatform.IOS:
        if version is None or version < (15, 0) or not _at_most(version, (27, 99, 99)):
            return DeviceAssessment(
                DeviceStatus.UNSUPPORTED,
                (),
                tuple(cannot),
                "iOS logical acquisition is scoped to iOS 15 through 27.x.",
            )
        if device.properties.get("backup_encryption") is not True:
            return DeviceAssessment(
                DeviceStatus.UNSUPPORTED,
                (),
                tuple(cannot),
                "Encrypted backup is not confirmed enabled. This tool will not change device settings.",
            )
        if device.jailbroken:
            chip = str(device.properties.get("chip", ""))
            jailbreak_supported = _in_ios_jailbreak_range(chip, version)
            if jailbreak_supported is None:
                return DeviceAssessment(
                    DeviceStatus.PARTIAL,
                    ("Encrypted iOS logical backup",),
                    tuple(cannot)
                    + ("Jailbreak support needs the model's last supported iOS release.",),
                    "Already-jailbroken extraction is not inferred from an unknown chipset.",
                )
            if not jailbreak_supported:
                return DeviceAssessment(
                    DeviceStatus.UNSUPPORTED,
                    (),
                    tuple(cannot),
                    f"Jailbroken {chip} on iOS {device.os_version} is outside the requested version matrix.",
                )
            return DeviceAssessment(
                DeviceStatus.PARTIAL,
                ("Encrypted iOS logical backup",),
                tuple(cannot)
                + ("Jailbroken filesystem acquisition is not enabled by this adapter.",),
                "The device is already jailbroken, but this adapter only performs logical backups.",
            )
        return DeviceAssessment(
            DeviceStatus.READY,
            ("Encrypted iOS logical backup",),
            tuple(cannot),
            "Backup encryption must already be enabled; this tool will not change device settings.",
        )

    if device.platform == DevicePlatform.ANDROID:
        if version is None or version[0] < 10 or version[0] > 17:
            return DeviceAssessment(
                DeviceStatus.UNSUPPORTED,
                (),
                tuple(cannot),
                "Android acquisition is scoped to Android 10 through 17.",
            )
        wearable_detected = bool(device.properties.get("wearable_device_detected"))
        if device.wearable_os_version:
            wearable_version = version_tuple(device.wearable_os_version)
            if wearable_version and wearable_version < (3,):
                return DeviceAssessment(
                    DeviceStatus.UNSUPPORTED,
                    (),
                    tuple(cannot),
                    "Wear OS 2 is out of scope; Wear OS 3 and later are supported over ADB.",
                )
        can_acquire = ("User-visible vendor exports only",)
        android_cannot = tuple(cannot) + (
            "App-private health databases and real-time vital signs are not acquired.",
        )
        if wearable_detected and not device.wearable_os_version:
            android_cannot += (
                "The Wear OS version could not be verified; Wear OS-specific health data collection is not implemented.",
            )
        return DeviceAssessment(
            DeviceStatus.PARTIAL,
            can_acquire,
            android_cannot,
            (
                "Wearable identified, but its Wear OS version is unverified; only selected public exports can be acquired."
                if wearable_detected and not device.wearable_os_version
                else "ADB device-state and selected public export access only; no root escalation or app-private collection is attempted."
            ),
        )

    if device.platform in {DevicePlatform.GARMIN, DevicePlatform.FITBIT}:
        return DeviceAssessment(
            DeviceStatus.PARTIAL,
            ("Vendor exports or companion-app data supplied by the user",),
            ("Direct device access is unsupported.",),
            "Only vendor exports or companion-app data are in scope.",
        )

    return DeviceAssessment(
        DeviceStatus.UNSUPPORTED,
        (),
        tuple(cannot),
        "Platform is outside the supported acquisition scope.",
    )


def unsupported_reason(target: str) -> str:
    reasons = {
        "wear_os_2": "Wear OS 2 is unsupported; only Wear OS 3 and later are in scope.",
        "tizen": "Tizen is unsupported.",
        "harmonyos": "HarmonyOS is unsupported.",
        "proprietary_rtos": "Proprietary RTOS bands are unsupported.",
        "direct_apple_watch": "Direct Apple Watch extraction is unsupported; use data synced to the iPhone.",
        "rooting": "Rooting is out of scope; an already-rooted device may be inspected without escalation.",
        "jailbreaking": "Jailbreaking is out of scope; an already-jailbroken device may be assessed.",
        "bypass": "Passcode and encryption bypass are unsupported.",
        "streaming": "Real-time vital-sign streaming is unsupported.",
    }
    return reasons.get(target, "Unsupported target or operation.")
