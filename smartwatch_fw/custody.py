"""Hash-chain, durable file helpers, and local demo anchoring."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
from typing import Any, Protocol

GENESIS_HASH = "0" * 64
_ledger_lock = threading.RLock()


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    first_broken_sequence: int | None
    reason: str | None
    head_hash: str
    entries_checked: int


class AnchorBackend(Protocol):
    name: str

    def publish(self, head_hash: str, receipt_path: Path) -> dict[str, str]: ...

    def verify(self, receipt: dict[str, Any], receipt_path: Path) -> bool: ...


class LocalDemoAnchor:
    """Local-only anchor demonstration; it is not an external timestamp proof."""

    name = "local-demo"

    def publish(self, head_hash: str, receipt_path: Path) -> dict[str, str]:
        timestamp = utc_timestamp()
        payload = {
            "backend": self.name,
            "head_hash": head_hash,
            "timestamp": timestamp,
        }
        receipt_hash = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
        record = {**payload, "receipt": receipt_hash}
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = canonical_json_bytes(record) + b"\n"
        with _ledger_lock, _exclusive_ledger_lock(receipt_path):
            with receipt_path.open("ab", buffering=0) as stream:
                stream.write(encoded)
                os.fsync(stream.fileno())
        return {**payload, "proof": receipt_hash}

    def verify(self, receipt: dict[str, Any], receipt_path: Path) -> bool:
        if not receipt_path.is_file():
            return False
        try:
            for line in receipt_path.read_text(encoding="utf-8").splitlines():
                record = json.loads(line)
                payload = {
                    "backend": record["backend"],
                    "head_hash": record["head_hash"],
                    "timestamp": record["timestamp"],
                }
                expected = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
                if (
                    record.get("receipt") == expected
                    and receipt.get("proof") == expected
                    and all(receipt.get(key) == value for key, value in payload.items())
                ):
                    return True
        except (OSError, ValueError, KeyError, TypeError):
            return False
        return False


@contextmanager
def _exclusive_ledger_lock(ledger_path: Path):
    lock_name = hashlib.sha256(
        str(ledger_path.resolve()).encode("utf-8")
    ).hexdigest()
    lock_path = Path(tempfile.gettempdir()) / f"wearableparser-custody-{lock_name}.lock"
    with lock_path.open("a+b") as lock_stream:
        if lock_path.stat().st_size == 0:
            lock_stream.write(b"\0")
            lock_stream.flush()
        lock_stream.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock_stream.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            lock_stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock_stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock_stream.fileno(), fcntl.LOCK_UN)


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def sha256_file(path: str | Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def verify_chain_file(path: str | Path) -> ChainVerification:
    ledger_path = Path(path)
    if not ledger_path.is_file():
        return ChainVerification(False, 1, "Custody ledger is missing.", GENESIS_HASH, 0)
    try:
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        return ChainVerification(False, 1, f"Could not read ledger: {error}", GENESIS_HASH, 0)
    if not lines:
        return ChainVerification(False, 1, "Custody ledger is empty.", GENESIS_HASH, 0)

    previous = GENESIS_HASH
    checked = 0
    canonical_seen = False
    canonical_case_id = None
    for sequence, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return ChainVerification(
                False, sequence, "Entry is not valid JSON.", previous, checked
            )
        if not isinstance(record, dict):
            return ChainVerification(
                False, sequence, "Entry must be a JSON object.", previous, checked
            )

        if "entry_hash" in record:
            canonical_seen = True
            claimed = record.get("entry_hash")
            if record.get("sequence") != sequence:
                reason = "Sequence number does not match ledger position."
            elif record.get("previous_entry_hash") != previous:
                reason = "Previous-entry hash does not match."
            else:
                required = {
                    "sequence",
                    "action",
                    "actor",
                    "timestamp",
                    "case_id",
                    "artifact_id",
                    "artifact_sha256",
                    "details",
                    "previous_entry_hash",
                    "entry_hash",
                }
                missing = required.difference(record)
                if missing:
                    return ChainVerification(
                        False,
                        sequence,
                        f"Entry is missing required fields: {', '.join(sorted(missing))}.",
                        previous,
                        checked,
                    )
                timestamp = record.get("timestamp")
                try:
                    parsed_timestamp = datetime.fromisoformat(
                        timestamp.replace("Z", "+00:00")
                    )
                except (AttributeError, TypeError, ValueError):
                    parsed_timestamp = None
                if (
                    type(record.get("sequence")) is not int
                    or not isinstance(record.get("action"), str)
                    or not isinstance(record.get("actor"), str)
                    or not isinstance(record.get("case_id"), str)
                    or not isinstance(record.get("details"), dict)
                    or not isinstance(record.get("artifact_id"), (str, type(None)))
                    or not isinstance(record.get("artifact_sha256"), (str, type(None)))
                    or not isinstance(timestamp, str)
                    or not timestamp.endswith("Z")
                    or parsed_timestamp is None
                    or parsed_timestamp.utcoffset() != timezone.utc.utcoffset(None)
                ):
                    return ChainVerification(
                        False, sequence, "Entry fields have invalid types or timestamp.", previous, checked
                    )
                artifact_digest = record.get("artifact_sha256")
                if artifact_digest is not None and (
                    len(artifact_digest) != 64
                    or any(character not in "0123456789abcdef" for character in artifact_digest)
                ):
                    return ChainVerification(
                        False, sequence, "Artifact SHA-256 is malformed.", previous, checked
                    )
                if canonical_case_id is not None and record["case_id"] != canonical_case_id:
                    return ChainVerification(
                        False, sequence, "Case ID changes within the ledger.", previous, checked
                    )
                canonical_case_id = record["case_id"]
                payload = {key: value for key, value in record.items() if key != "entry_hash"}
                try:
                    actual = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
                except (TypeError, ValueError):
                    actual = ""
                reason = "" if actual == claimed else "Entry hash does not match its contents."
        else:
            claimed = record.get("hash")
            if record.get("prev") != previous:
                reason = "Previous-entry hash does not match."
            else:
                payload = {key: value for key, value in record.items() if key != "hash"}
                try:
                    actual = hashlib.sha256(
                        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
                    ).hexdigest()
                except (TypeError, ValueError):
                    actual = ""
                reason = "" if actual == claimed else "Entry hash does not match its contents."

        if reason:
            return ChainVerification(False, sequence, reason, previous, checked)
        previous = str(claimed)
        checked = sequence

    checkpoint_path = ledger_path.with_suffix(ledger_path.suffix + ".head")
    if canonical_seen and not checkpoint_path.exists():
        return ChainVerification(
            False, checked, "Local head checkpoint is missing.", previous, checked
        )
    if checkpoint_path.exists():
        try:
            checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ChainVerification(
                False, checked, "Local head checkpoint is unreadable.", previous, checked
            )
        if not isinstance(checkpoint, dict):
            return ChainVerification(
                False, checked, "Local head checkpoint must be a JSON object.", previous, checked
            )
        checkpoint_sequence = checkpoint.get("sequence")
        if (
            not isinstance(checkpoint_sequence, int)
            or isinstance(checkpoint_sequence, bool)
        ):
            checkpoint_sequence = checked
        if (
            checkpoint.get("sequence") != checked
            or checkpoint.get("entry_hash") != previous
        ):
            if checkpoint_sequence > checked:
                first_broken = checked + 1
            elif checkpoint_sequence < checked:
                first_broken = checkpoint_sequence + 1
            else:
                first_broken = checked
            return ChainVerification(
                False,
                max(first_broken, 1),
                "Ledger tail does not match the local head checkpoint.",
                previous,
                checked,
            )

    return ChainVerification(True, None, None, previous, checked)


def append_ledger_entry(
    path: str | Path,
    *,
    action: str,
    actor: str,
    case_id: str,
    artifact_id: str | None,
    artifact_sha256: str | None,
    details: dict[str, Any],
) -> dict[str, Any]:
    ledger_path = Path(path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with _ledger_lock, _exclusive_ledger_lock(ledger_path):
        verification = verify_chain_file(ledger_path) if ledger_path.exists() else None
        if verification is not None and not verification.valid:
            raise ValueError(
                "Refusing to append to an invalid custody ledger: "
                f"entry {verification.first_broken_sequence}: {verification.reason}"
            )
        previous = verification.head_hash if verification else GENESIS_HASH
        sequence = verification.entries_checked + 1 if verification else 1
        payload = {
            "sequence": sequence,
            "action": str(action),
            "actor": str(actor or "unspecified"),
            "timestamp": utc_timestamp(),
            "case_id": str(case_id),
            "artifact_id": artifact_id,
            "artifact_sha256": artifact_sha256,
            "details": details,
            "previous_entry_hash": previous,
        }
        record = {
            **payload,
            "entry_hash": hashlib.sha256(canonical_json_bytes(payload)).hexdigest(),
        }
        encoded = canonical_json_bytes(record) + b"\n"
        descriptor = os.open(
            ledger_path,
            os.O_CREAT | os.O_APPEND | os.O_WRONLY,
            0o600,
        )
        try:
            written = 0
            while written < len(encoded):
                written += os.write(descriptor, encoded[written:])
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        atomic_write_text(
            ledger_path.with_suffix(ledger_path.suffix + ".head"),
            json.dumps(
                {"sequence": sequence, "entry_hash": record["entry_hash"]},
                sort_keys=True,
                separators=(",", ":"),
            ) + "\n",
        )
        return record


def atomic_write_bytes(path: str | Path, data: bytes) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination


def atomic_write_text(path: str | Path, text: str) -> Path:
    return atomic_write_bytes(path, text.encode("utf-8"))


def atomic_copy_file(source: str | Path, destination: str | Path) -> Path:
    source_path = Path(source)
    destination_path = Path(destination)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination_path.name}.", suffix=".tmp", dir=destination_path.parent
    )
    temporary = Path(temporary_name)
    try:
        with source_path.open("rb") as input_stream, os.fdopen(descriptor, "wb") as output_stream:
            shutil.copyfileobj(input_stream, output_stream)
            output_stream.flush()
            os.fsync(output_stream.fileno())
        os.replace(temporary, destination_path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination_path


def set_read_only(path: str | Path) -> None:
    os.chmod(path, 0o444)
