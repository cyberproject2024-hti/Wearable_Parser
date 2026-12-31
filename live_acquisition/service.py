from __future__ import annotations

import importlib
from pathlib import Path
from typing import Sequence

from .audit import AcquisitionAuditLog
from .models import (
    AcquisitionProfile,
    AcquisitionResult,
    DeviceInfo,
    DevicePlatform,
    DeviceStatus,
)
from .policy import DeviceAssessment, assess_device


def discover_devices(
    platform: str | DevicePlatform, audit: AcquisitionAuditLog
) -> list[DeviceInfo]:
    selected = DevicePlatform(platform)
    if selected == DevicePlatform.ANDROID:
        adapter = importlib.import_module(".adapters.android", __package__)
    elif selected == DevicePlatform.IOS:
        adapter = importlib.import_module(".adapters.ios", __package__)
    else:
        return []
    return adapter.discover(audit)


def assess(device: DeviceInfo) -> DeviceAssessment:
    return assess_device(device)


def validate_acquisition_profile(
    device: DeviceInfo, profile: str | AcquisitionProfile
) -> None:
    selected = AcquisitionProfile(profile)
    if selected == AcquisitionProfile.ROOTED_ANDROID:
        raise ValueError(
            "Rooted Android acquisition is not implemented; no root or su commands are run."
        )
    if selected == AcquisitionProfile.JAILBROKEN_IPHONE:
        raise ValueError(
            "Jailbroken iPhone acquisition is not implemented; no filesystem extraction is run."
        )
    expected_platform = (
        DevicePlatform.ANDROID
        if selected == AcquisitionProfile.NON_ROOTED_ANDROID
        else DevicePlatform.IOS
    )
    if device.platform != expected_platform:
        raise ValueError("The selected acquisition profile does not match the device platform.")
    if selected == AcquisitionProfile.NON_ROOTED_ANDROID and device.rooted is not False:
        raise ValueError(
            "Non-rooted Android profile requires ADB to confirm the device shell is not root."
        )
    if (
        selected == AcquisitionProfile.NON_JAILBROKEN_IPHONE
        and device.jailbroken is True
    ):
        raise ValueError(
            "The non-jailbroken iPhone profile cannot be used with a jailbroken device."
        )


def list_exports(
    device: DeviceInfo,
    audit: AcquisitionAuditLog,
    *,
    include_vendor_exports: bool = False,
) -> list[dict[str, object]]:
    if device.platform != DevicePlatform.ANDROID:
        return []
    adapter = importlib.import_module(".adapters.android", __package__)
    return adapter.list_exports(
        device, audit, include_vendor_exports=include_vendor_exports
    )


def acquire_device(
    device: DeviceInfo,
    destination: str | Path,
    audit: AcquisitionAuditLog,
    *,
    password: str | None = None,
    selected_exports: Sequence[str] = (),
    include_device_context: bool = True,
    include_vendor_exports: bool = False,
    profile: str | AcquisitionProfile,
) -> AcquisitionResult:
    try:
        validate_acquisition_profile(device, profile)
    except ValueError as error:
        return AcquisitionResult(DeviceStatus.UNSUPPORTED, str(error))
    assessment = assess_device(device)
    if assessment.status in {
        DeviceStatus.UNSUPPORTED,
        DeviceStatus.DISCONNECTED,
        DeviceStatus.DENIED,
        DeviceStatus.FAILED,
    }:
        return AcquisitionResult(
            assessment.status,
            assessment.reason or "The selected device is not eligible for acquisition.",
        )
    if device.platform == DevicePlatform.IOS:
        adapter = importlib.import_module(".adapters.ios", __package__)
        return adapter.acquire_encrypted_backup(
            device, destination, password or "", audit
        )
    if device.platform == DevicePlatform.ANDROID:
        adapter = importlib.import_module(".adapters.android", __package__)
        return adapter.acquire_exports(
            device,
            destination,
            selected_exports,
            audit,
            include_device_context=include_device_context,
            include_vendor_exports=include_vendor_exports,
        )
    return AcquisitionResult(
        DeviceStatus.UNSUPPORTED,
        "Garmin and Fitbit direct-device acquisition is unsupported; use a vendor export or companion-app data.",
    )
