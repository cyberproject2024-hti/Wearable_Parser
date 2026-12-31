from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import secrets
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import urlparse

from .audit import AcquisitionAuditLog
from .models import DeviceInfo, DevicePlatform
from .policy import assess_device
from .service import (
    acquire_device,
    discover_devices,
    list_exports,
    validate_acquisition_profile,
)

_MAX_REQUEST_BYTES = 1024 * 1024
_BUNDLE_TTL_SECONDS = 15 * 60


def _safe_relative_transfer_path(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("A relative transfer path is required.")
    if "\\" in value:
        raise ValueError("Transfer paths must use '/' separators.")
    if value.startswith("/") or PurePosixPath(value).is_absolute():
        raise ValueError("Absolute paths and '..' are not allowed.")
    if PureWindowsPath(value).is_absolute():
        raise ValueError("Absolute paths and '..' are not allowed.")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise ValueError("Absolute paths and '..' are not allowed.")
    return path.as_posix()


def _remove_transfer_directory(directory: Path) -> None:
    for path in sorted(directory.rglob("*"), reverse=True):
        if path.is_file():
            path.unlink()
        elif path.is_dir():
            path.rmdir()
    directory.rmdir()


class HelperState:
    def __init__(self, origin: str, audit_path: Path):
        parsed = urlparse(origin)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ValueError("The allowed website origin must be an exact HTTPS origin.")
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.audit = AcquisitionAuditLog(audit_path)
        self.pairing_token = secrets.token_urlsafe(32)
        self._lock = threading.Lock()
        self.acquisition_lock = threading.Lock()
        self.transfers: dict[str, dict] = {}
        self._print_pairing_token()

    def _print_pairing_token(self) -> None:
        print(f"One-time pairing token: {self.pairing_token}", file=sys.stderr, flush=True)

    def consume_pairing_token(self, value: str | None) -> bool:
        with self._lock:
            if not value or not secrets.compare_digest(value, self.pairing_token):
                return False
            self.pairing_token = secrets.token_urlsafe(32)
            self._print_pairing_token()
            return True

    def add_transfer(self, directory: Path, files: list[dict]) -> str:
        transfer_id = secrets.token_urlsafe(24)
        with self._lock:
            self.cleanup_expired()
            normalized_files = []
            for item in files:
                item = dict(item)
                item["name"] = _safe_relative_transfer_path(item["name"])
                normalized_files.append(item)
            self.transfers[transfer_id] = {
                "directory": directory,
                "files": {item["id"]: item for item in normalized_files},
                "created": time.monotonic(),
                "remaining": {item["id"] for item in normalized_files},
            }
        return transfer_id

    def cleanup_expired(self) -> None:
        now = time.monotonic()
        expired = [
            transfer_id
            for transfer_id, item in self.transfers.items()
            if now - item["created"] > _BUNDLE_TTL_SECONDS
        ]
        for transfer_id in expired:
            item = self.transfers.pop(transfer_id)
            _remove_transfer_directory(item["directory"])

    def take_file(self, transfer_id: str, file_id: str) -> Path | None:
        with self._lock:
            self.cleanup_expired()
            transfer = self.transfers.get(transfer_id)
            if transfer is None or file_id not in transfer["remaining"]:
                return None
            item = transfer["files"].get(file_id)
            if item is None:
                return None
            transfer["remaining"].remove(file_id)
            relative = _safe_relative_transfer_path(item["name"])
            path = transfer["directory"] / Path(*relative.split("/"))
            if transfer["directory"] not in path.parents:
                return None
            return path

    def finish_file_transfer(self, transfer_id: str) -> None:
        with self._lock:
            transfer = self.transfers.get(transfer_id)
            if transfer is None or transfer["remaining"]:
                return
            self.transfers.pop(transfer_id)
        _remove_transfer_directory(transfer["directory"])


def _device_to_dict(device: DeviceInfo) -> dict:
    value = {
        "device_id": device.device_id,
        "platform": device.platform.value,
        "model": device.model,
        "os_version": device.os_version,
        "connected": device.connected,
        "trusted": device.trusted,
        "locked": device.locked,
        "rooted": device.rooted,
        "jailbroken": device.jailbroken,
        "wearable_os_version": device.wearable_os_version,
        "properties": device.properties,
    }
    assessment = assess_device(device)
    value["assessment"] = {
        "status": assessment.status.value,
        "can_acquire": list(assessment.can_acquire),
        "cannot_acquire": list(assessment.cannot_acquire),
        "reason": assessment.reason,
    }
    return value


def _device_from_id(platform: str, device_id: str, audit: AcquisitionAuditLog) -> DeviceInfo:
    if not isinstance(platform, str) or not isinstance(device_id, str) or not device_id:
        raise ValueError("A valid platform and device ID are required.")
    selected = DevicePlatform(platform)
    for device in discover_devices(selected, audit):
        if secrets.compare_digest(device.device_id, device_id):
            return device
    raise ValueError("The selected device is no longer connected.")


class LiveHelperHandler(BaseHTTPRequestHandler):
    server: "LiveHelperServer"

    def log_message(self, _format: str, *_args) -> None:
        return

    @property
    def state(self) -> HelperState:
        return self.server.state

    def _valid_request_origin(self) -> bool:
        return (
            self.headers.get("Host") == self.server.expected_host
            and self.headers.get("Origin") == self.state.origin
        )

    def _send_json(self, status: int, value: dict) -> None:
        payload = json.dumps(value, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", self.state.origin)
        self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(payload)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _read_json(self) -> dict:
        length_text = self.headers.get("Content-Length", "")
        if not length_text.isdigit():
            raise ValueError("A valid Content-Length header is required.")
        length = int(length_text)
        if length > _MAX_REQUEST_BYTES:
            raise ValueError("Request body exceeds the allowed size.")
        value = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object.")
        return value

    def _handle_acquisition(self, payload: dict) -> None:
        profile = payload.get("profile")
        if not isinstance(profile, str):
            self._send_error_json(400, "An acquisition profile is required.")
            return
        include_device_context = payload.get("include_device_context", True)
        include_vendor_exports = payload.get("include_vendor_exports", False)
        if not isinstance(include_device_context, bool) or not isinstance(
            include_vendor_exports, bool
        ):
            self._send_error_json(400, "Acquisition options must be boolean values.")
            return
        selected_exports = payload.get("selected_exports", [])
        if (
            not isinstance(selected_exports, list)
            or any(not isinstance(item, str) for item in selected_exports)
        ):
            self._send_error_json(400, "Selected exports must be a list of filenames.")
            return
        try:
            selected_exports = [
                _safe_relative_transfer_path(item) for item in selected_exports
            ]
        except ValueError as error:
            self._send_error_json(400, str(error))
            return
        if not self.state.consume_pairing_token(self.headers.get("X-Pairing-Token")):
            self._send_error_json(401, "Pairing token is missing, invalid, or already used.")
            return
        preflight_audit_start = self.state.audit.entry_count
        device = _device_from_id(
            payload.get("platform", ""),
            payload.get("device_id", ""),
            self.state.audit,
        )
        try:
            validate_acquisition_profile(device, profile)
        except ValueError as error:
            self._send_error_json(400, str(error))
            return
        assessment = assess_device(device)
        prompt = (
            f"Approve acquisition from {device.model} "
            f"(device {device.device_id}, OS {device.os_version})? "
            f"Available: {', '.join(assessment.can_acquire) or 'none'}. "
            "Type ACQUIRE to continue: "
        )
        try:
            approved = input(prompt).strip() == "ACQUIRE"
        except EOFError:
            approved = False
        if not approved:
            self.state.audit.record(
                "HELPER_ACQUISITION_DECLINED",
                platform=device.platform.value,
                device_id=device.device_id,
            )
            self._send_json(
                200,
                {"status": "denied", "message": "Helper-side confirmation was declined."},
            )
            return
        self.state.audit.record(
            "HELPER_ACQUISITION_CONFIRMED",
            platform=device.platform.value,
            profile=profile,
            device_id=device.device_id,
            model=device.model,
            os_version=device.os_version,
        )
        password = None
        if device.platform == DevicePlatform.IOS:
            password = getpass.getpass(
                "iPhone encrypted-backup password (not sent to the browser or logged): "
            )
        transfer_directory = Path(
            tempfile.mkdtemp(prefix="wearable-live-transfer-")
        )
        acquisition_audit = AcquisitionAuditLog(
            transfer_directory / "live_acquisition.jsonl"
        )
        preflight_entries = self.state.audit.snapshot(preflight_audit_start)
        for entry in preflight_entries:
            entry_details = entry.get("details", {})
            if not (
                entry_details.get("device_id") == device.device_id
                or (
                    entry.get("action") == "DEVICE_COMMAND"
                    and entry_details.get("platform") == device.platform.value
                    and "device_id" not in entry_details
                )
            ):
                continue
            acquisition_audit.record("DEVICE_PREFLIGHT_AUDIT_EVENT", event=entry)
        acquisition_audit.record(
            "HELPER_ACQUISITION_CONFIRMED",
            platform=device.platform.value,
            profile=profile,
            device_id=device.device_id,
            model=device.model,
            os_version=device.os_version,
            include_device_context=include_device_context,
            include_vendor_exports=include_vendor_exports,
            selected_exports=selected_exports,
        )
        try:
            result = acquire_device(
                device,
                transfer_directory,
                acquisition_audit,
                password=password,
                selected_exports=selected_exports,
                include_device_context=include_device_context,
                include_vendor_exports=include_vendor_exports,
                profile=profile,
            )
        except Exception:
            _remove_transfer_directory(transfer_directory)
            raise
        audit_entries = acquisition_audit.snapshot()
        audit_digest = acquisition_audit.sha256()
        result.details["audit_entries"] = audit_entries
        result.details["audit_log_sha256"] = audit_digest
        self.state.audit.record(
            "HELPER_ACQUISITION_AUDIT_LINK",
            acquisition_id=result.details.get("acquisition_id"),
            device_id=device.device_id,
            audit_log_sha256=audit_digest,
            entries=len(audit_entries),
        )
        files = []
        for path in result.files:
            try:
                relative_name = _safe_relative_transfer_path(
                    path.relative_to(transfer_directory).as_posix()
                )
            except ValueError:
                raise
            except Exception:
                relative_name = _safe_relative_transfer_path(path.name)
            digest = result.sha256.get(relative_name)
            if not digest:
                digest = result.sha256.get(path.name)
            if not digest:
                raise RuntimeError(f"Acquired file has no recorded SHA-256: {path.name}")
            file_id = secrets.token_urlsafe(18)
            files.append(
                {
                    "id": file_id,
                    "name": relative_name,
                    "size": path.stat().st_size,
                    "sha256": digest,
                }
            )
        transfer_id = (
            self.state.add_transfer(transfer_directory, files) if files else None
        )
        if not files:
            _remove_transfer_directory(transfer_directory)
        self._send_json(
            200,
            {
                "status": result.status.value,
                "message": result.message,
                "partial": result.partial,
                "details": result.details,
                "transfer_id": transfer_id if files else None,
                "files": files,
            },
        )

    def do_OPTIONS(self) -> None:
        if not self._valid_request_origin():
            self.send_error(403)
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", self.state.origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Pairing-Token")
        self.send_header("Access-Control-Max-Age", "300")
        if self.headers.get("Access-Control-Request-Private-Network") == "true":
            self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Vary", "Origin")
        self.end_headers()

    def do_POST(self) -> None:
        if not self._valid_request_origin():
            self._send_error_json(403, "Invalid Host or website origin.")
            return
        try:
            payload = self._read_json()
            if self.path == "/v1/acquire":
                if not self.state.acquisition_lock.acquire(blocking=False):
                    self._send_error_json(409, "Another acquisition is already in progress.")
                    return
                try:
                    self._handle_acquisition(payload)
                finally:
                    self.state.acquisition_lock.release()
                return
            if self.path == "/v1/discover":
                if not isinstance(payload.get("platform"), str):
                    raise ValueError("Platform must be Android or iPhone.")
                platform = DevicePlatform(payload["platform"])
                devices = discover_devices(platform, self.state.audit)
                self._send_json(200, {"devices": [_device_to_dict(item) for item in devices]})
                return
            if self.path == "/v1/preview":
                include_vendor_exports = payload.get(
                    "include_vendor_exports", False
                )
                if not isinstance(include_vendor_exports, bool):
                    raise ValueError(
                        "The vendor-export inspection option must be a boolean."
                    )
                device = _device_from_id(
                    payload.get("platform", ""),
                    payload.get("device_id", ""),
                    self.state.audit,
                )
                assessment = assess_device(device)
                exports = (
                    list_exports(
                        device,
                        self.state.audit,
                        include_vendor_exports=include_vendor_exports,
                    )
                    if assessment.status.value not in {"unsupported", "denied", "disconnected"}
                    else []
                )
                self._send_json(
                    200,
                    {
                        "device": _device_to_dict(device),
                        "exports": exports,
                    },
                )
                return
            self._send_error_json(404, "Unsupported helper action.")
        except (ValueError, KeyError) as error:
            self._send_error_json(400, str(error))
        except Exception as error:
            self.state.audit.record("HELPER_ERROR", error_type=type(error).__name__)
            self._send_error_json(500, "The helper action failed; see its local audit log.")

    def do_GET(self) -> None:
        if not self._valid_request_origin():
            self._send_error_json(403, "Invalid Host or website origin.")
            return
        if self.path == "/v1/health":
            self._send_json(200, {"api_version": 1})
            return
        parts = self.path.split("/")
        if len(parts) != 5 or parts[1:3] != ["v1", "file"]:
            self._send_error_json(404, "Unsupported helper action.")
            return
        transfer_id, file_id = parts[3], parts[4]
        path = self.state.take_file(transfer_id, file_id)
        if path is None or not path.is_file():
            self._send_error_json(404, "File is unavailable or has already been downloaded.")
            return
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        download_name = (
            path.name.replace('"', "_").replace("\r", "_").replace("\n", "_")
        )
        self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", self.state.origin)
        self.send_header("Vary", "Origin")
        self.end_headers()
        try:
            with path.open("rb") as handle:
                while True:
                    block = handle.read(1024 * 1024)
                    if not block:
                        break
                    self.wfile.write(block)
        finally:
            self.state.finish_file_transfer(transfer_id)


class LiveHelperServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, address: tuple[str, int], state: HelperState):
        if address[0] != "127.0.0.1":
            raise ValueError("The live helper must bind only to 127.0.0.1.")
        self.state = state
        super().__init__(address, LiveHelperHandler)
        self.expected_host = f"{self.server_address[0]}:{self.server_address[1]}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WearableParser local live-acquisition helper")
    parser.add_argument("--origin", required=True, help="Exact HTTPS origin of the website.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=Path.home() / ".wearable-parser" / "live-acquisition.jsonl",
    )
    args = parser.parse_args(argv)
    state = HelperState(args.origin, args.audit_log)
    server = LiveHelperServer(("127.0.0.1", args.port), state)
    print(
        f"Listening on http://127.0.0.1:{args.port}; allowed website origin: {state.origin}",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
