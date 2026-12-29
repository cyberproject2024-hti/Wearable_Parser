from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class DevicePlatform(str, Enum):
    ANDROID = "android"
    IOS = "ios"
    GARMIN = "garmin"
    FITBIT = "fitbit"


class AcquisitionProfile(str, Enum):
    ROOTED_ANDROID = "rooted_android"
    NON_ROOTED_ANDROID = "non_rooted_android"
    NON_JAILBROKEN_IPHONE = "non_jailbroken_iphone"
    JAILBROKEN_IPHONE = "jailbroken_iphone"


class DeviceStatus(str, Enum):
    READY = "ready"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    DENIED = "denied"
    DISCONNECTED = "disconnected"
    FAILED = "failed"


@dataclass(frozen=True)
class DeviceInfo:
    device_id: str
    platform: DevicePlatform
    model: str = "unknown"
    os_version: str = "unknown"
    connected: bool = True
    trusted: bool | None = None
    locked: bool | None = None
    rooted: bool | None = None
    jailbroken: bool | None = None
    wearable_os_version: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AcquisitionResult:
    status: DeviceStatus
    message: str
    files: tuple[Path, ...] = ()
    sha256: dict[str, str] = field(default_factory=dict)
    partial: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["status"] = self.status.value
        value["files"] = [str(path) for path in self.files]
        return value
