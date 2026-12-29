"""Opt-in device acquisition. Import device adapters only from explicit actions."""

from .models import AcquisitionResult, DeviceInfo, DevicePlatform, DeviceStatus
from .policy import assess_device, unsupported_reason

__all__ = [
    "AcquisitionResult",
    "DeviceInfo",
    "DevicePlatform",
    "DeviceStatus",
    "assess_device",
    "unsupported_reason",
]
