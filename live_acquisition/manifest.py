from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable
import uuid


def new_acquisition_id() -> str:
    return uuid.uuid4().hex[:12]


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return json.dumps(
        manifest,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def manifest_sha256(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_manifest_bytes(manifest)).hexdigest()


def package_sha256(files: Iterable[dict[str, Any]]) -> str | None:
    inventory = []
    for item in files:
        digest = item.get("sha256_intake") or item.get("sha256_host")
        size = item.get("bytes")
        path = item.get("path")
        if (
            not isinstance(path, str)
            or not path
            or not isinstance(digest, str)
            or len(digest) != 64
            or type(size) is not int
            or size < 0
        ):
            return None
        inventory.append(
            {"path": path, "bytes": size, "sha256": digest.lower()}
        )
    if not inventory:
        return None
    return hashlib.sha256(canonical_manifest_bytes(inventory)).hexdigest()


def build_manifest(
    *,
    acquisition_id: str,
    acquisition_method: str,
    package_path: str,
    device: dict[str, Any],
    selected_options: dict[str, Any],
    files: Iterable[dict[str, Any]],
    limitations: Iterable[str] = (),
) -> tuple[dict[str, Any], str]:
    manifest_files = sorted(files, key=lambda item: str(item["path"]))
    manifest = {
        "schema_version": 1,
        "acquisition_id": acquisition_id,
        "acquisition_method": acquisition_method,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "timezone": "UTC",
        "package_path": package_path,
        "device": device,
        "selected_options": selected_options,
        "files": manifest_files,
        "package_sha256": package_sha256(manifest_files),
        "limitations": list(limitations),
    }
    return manifest, manifest_sha256(manifest)
