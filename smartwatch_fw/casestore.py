"""Path-based local case storage with compatibility for legacy case folders."""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
import unicodedata
import zipfile
from pathlib import Path
from typing import Any

import pandas as pd

from . import Case
from .custody import (
    AnchorBackend,
    ChainVerification,
    atomic_write_bytes,
    atomic_write_text,
    sha256_file,
    verify_chain_file,
)
from .settings import default_data_dir

log = logging.getLogger(__name__)


def new_case_id() -> str:
    return f"SWF-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def sanitize_case_id(value: str) -> str:
    case_id = unicodedata.normalize("NFC", str(value)).strip()
    case_id = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "-", case_id)
    case_id = case_id.rstrip(" .")[:80].rstrip(" .")
    if not case_id or case_id in {".", ".."}:
        raise ValueError("Case ID must contain at least one usable character.")
    if case_id.split(".", 1)[0].upper() in {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }:
        case_id = f"CASE-{case_id}"
    return case_id


class CaseStore:
    """Manage cases beneath a caller-selected cases directory."""

    RETENTION_DAYS = 30

    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root is not None else default_data_dir() / "cases"

    def case_path(self, case_id: str) -> Path:
        safe_id = sanitize_case_id(case_id)
        if safe_id != case_id:
            raise ValueError("Case ID contains unsafe path characters.")
        cases_root = self.root.resolve()
        case_root = (cases_root / safe_id).resolve()
        if case_root.parent != cases_root:
            raise ValueError("Case path is outside the configured cases directory.")
        return case_root

    def create_case(self, case_id: str | None = None, examiner: str = "unspecified",
                    authority: str = "unspecified") -> Case:
        safe_id = sanitize_case_id(case_id) if case_id else new_case_id()
        if (self.root / safe_id).exists():
            raise FileExistsError(f"Case already exists: {safe_id}")
        case = Case(safe_id, examiner, authority, self.root)
        metadata = {
            "case_id": case.id,
            "examiner": case.examiner,
            "authority": case.authority,
        }
        atomic_write_text(
            case.root / "case.json",
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        )
        return case

    def get_case(self, case_id: str) -> Case:
        safe_id = sanitize_case_id(case_id)
        info = self.case_info(safe_id)
        return Case(
            safe_id,
            info.get("examiner", "unspecified"),
            info.get("authority", "unspecified"),
            self.root,
        )

    def save(self, case: Case, samples: pd.DataFrame, findings: pd.DataFrame,
             outcome: dict[str, Any], meta: dict[str, Any], html: str) -> None:
        root = case.root
        sample_buffer = io.BytesIO()
        samples.to_csv(sample_buffer, index=False, compression="gzip")
        atomic_write_bytes(root / "samples.csv.gz", sample_buffer.getvalue())
        atomic_write_text(
            root / "findings.csv",
            findings.to_csv(index=False),
        )
        atomic_write_text(
            root / "outcome.json",
            json.dumps(outcome, indent=1, default=str),
        )
        atomic_write_text(
            root / "meta.json",
            json.dumps(meta, indent=1, default=str),
        )
        atomic_write_text(root / "report.html", html)

    def list(self) -> list[dict[str, Any]]:
        cases = []
        if not self.root.exists():
            return cases
        for metadata_path in sorted(self.root.glob("*/meta.json"), reverse=True):
            try:
                metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                log.warning("Skipping unreadable case metadata %s: %s", metadata_path, error)
                continue
            cases.append(metadata)
        return cases

    def list_all(self) -> list[dict[str, Any]]:
        if not self.root.exists():
            return []
        cases = []
        for case_root in self.root.iterdir():
            if not case_root.is_dir():
                continue
            try:
                cases.append(self.case_info(case_root.name))
            except (OSError, ValueError, TypeError) as error:
                log.warning("Skipping unreadable case %s: %s", case_root.name, error)
        return sorted(cases, key=lambda case: case["updated_at"], reverse=True)

    def delete_case(self, case_id: str) -> None:
        """Permanently remove one case directory, including evidence and custody data."""
        root = self.case_path(case_id)
        if not root.is_dir():
            raise FileNotFoundError(f"Case does not exist: {case_id}")
        shutil.rmtree(root)
        log.info("Deleted case bundle %s", case_id)

    def purge_expired(self, now: float | None = None) -> list[str]:
        """Remove analysed cases whose reports have been retained for over 30 days."""
        if not self.root.exists():
            return []
        current_time = time.time() if now is None else now
        cutoff = current_time - self.RETENTION_DAYS * 24 * 60 * 60
        expired = []
        for case_root in self.root.iterdir():
            if not case_root.is_dir():
                continue
            try:
                root = self.case_path(case_root.name)
            except ValueError as error:
                log.warning("Skipping unsafe case directory %s: %s", case_root, error)
                continue
            metadata = root / "meta.json"
            if not metadata.is_file():
                continue
            report_paths = (root / "report.html", root / "report.pdf")
            last_analysis_update = max(
                [metadata.stat().st_mtime]
                + [path.stat().st_mtime for path in report_paths if path.is_file()]
            )
            if last_analysis_update < cutoff:
                self.delete_case(root.name)
                expired.append(case_root.name)
        return expired

    def case_info(self, case_id: str) -> dict[str, Any]:
        root = self.case_path(case_id)
        if not root.is_dir():
            raise FileNotFoundError(f"Case does not exist: {case_id}")
        details: dict[str, Any] = {
            "case_id": case_id,
            "examiner": "unspecified",
            "authority": "unspecified",
            "family": "",
            "interface": "",
            "status": "NOT_ANALYSED",
            "headline": "",
            "evidence": [],
            "context": "",
            "acquisition_detail": "",
            "live_acquisition_profile": "",
            "provenance_note": "",
            "reports": [],
            "custody_error": "",
        }
        case_file = root / "case.json"
        if case_file.exists():
            case_details = json.loads(case_file.read_text(encoding="utf-8"))
            if not isinstance(case_details, dict):
                raise ValueError(f"Case metadata must be a JSON object: {case_file}")
            details.update(case_details)
        details["case_id"] = case_id
        meta_file = root / "meta.json"
        if meta_file.exists():
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                details.update({
                    key: meta[key]
                    for key in ("family", "interface", "status", "headline", "tz", "files")
                    if key in meta
                })
        custody_file = root / "custody.jsonl"
        if custody_file.exists():
            for line_number, line in enumerate(
                custody_file.read_text(encoding="utf-8").splitlines(), start=1
            ):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    details["custody_error"] = (
                        f"Malformed custody event at line {line_number}."
                    )
                    continue
                if not isinstance(event, dict):
                    details["custody_error"] = (
                        f"Malformed custody event at line {line_number}."
                    )
                    continue
                action = event.get("action")
                info = event.get("details", event.get("detail", {}))
                if not isinstance(info, dict):
                    details["custody_error"] = (
                        f"Malformed custody event at line {line_number}."
                    )
                    continue
                if action == "intake":
                    details["family"] = info.get("family", details["family"])
                    details["interface"] = info.get("interface", details["interface"])
                    details["acquisition_detail"] = info.get(
                        "acquisition_detail", details["acquisition_detail"]
                    )
                    details["live_acquisition_profile"] = info.get(
                        "live_acquisition_profile",
                        details["live_acquisition_profile"],
                    )
                    details["context"] = info.get(
                        "context", info.get("note", details["context"])
                    )
                    details["provenance_note"] = details["context"]
                    if "timezone" in info:
                        details["tz"] = info["timezone"]
                elif action in {"INGEST", "evidence_registered"}:
                    details["evidence"].append(info)
        verification = self.verify_chain(case_id)
        if not verification.valid and not details["custody_error"]:
            details["custody_error"] = (
                f"Custody chain failed at entry {verification.first_broken_sequence}: "
                f"{verification.reason}"
            )
        report_files = [
            path for path in (root / "report.pdf", root / "report.html")
            if path.is_file()
        ]
        details["reports"] = [
            {"name": path.name, "modified_at": path.stat().st_mtime}
            for path in report_files
        ]
        mtimes = [root.stat().st_mtime]
        for path in (case_file, meta_file, custody_file, *report_files):
            if path.exists():
                mtimes.append(path.stat().st_mtime)
        details["updated_at"] = max(mtimes)
        return details

    def load(self, case_id: str):
        root = self.case_path(case_id)
        samples = pd.read_csv(
            root / "samples.csv.gz",
            dtype={"participant_id": "string"},
        )
        samples["ts"] = pd.to_datetime(samples.ts, utc=True, format="ISO8601")
        return (
            json.loads((root / "meta.json").read_text(encoding="utf-8")),
            samples,
            pd.read_csv(root / "findings.csv"),
            json.loads((root / "outcome.json").read_text(encoding="utf-8")),
            (root / "report.html").read_text(encoding="utf-8"),
        )

    def bundle_to_path(self, case_id: str, destination: str | Path) -> Path:
        root = self.case_path(case_id)
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        os.close(descriptor)
        temporary = Path(temporary_name)
        try:
            with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
                for path in root.rglob("*"):
                    if path.is_file() and path.resolve() != target.resolve():
                        archive.write(path, path.relative_to(root))
            with temporary.open("rb+") as stream:
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            if temporary.exists():
                temporary.unlink()
        digest, size = sha256_file(target)
        case = self.get_case(case_id)
        if case.verify():
            case.log(
                "EXPORT",
                artifact_id=target.name,
                artifact_sha256=digest,
                path=str(target.resolve()),
                bytes=size,
                export_type="case_bundle",
            )
        else:
            log.warning("Exported case bundle with invalid custody chain: %s", case_id)
        return target

    def bundle(self, case_id: str) -> bytes:
        buffer = io.BytesIO()
        root = self.case_path(case_id)
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in root.rglob("*"):
                if path.is_file():
                    archive.write(path, path.relative_to(root))
        payload = buffer.getvalue()
        case = self.get_case(case_id)
        if case.verify():
            case.log(
                "EXPORT",
                artifact_id=f"{case_id}.zip",
                artifact_sha256=hashlib.sha256(payload).hexdigest(),
                bytes=len(payload),
                export_type="case_bundle",
            )
        else:
            log.warning("Exported case bundle with invalid custody chain: %s", case_id)
        return payload

    def custody(self, case_id: str) -> list[dict[str, Any]]:
        path = self.case_path(case_id) / "custody.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def verify_chain(self, case_id: str) -> ChainVerification:
        return verify_chain_file(self.case_path(case_id) / "custody.jsonl")

    def verify(self, case_id: str) -> bool:
        return self.verify_chain(case_id).valid

    def anchor(
        self, case_id: str, backend: AnchorBackend | None = None
    ) -> dict[str, Any]:
        return self.get_case(case_id).anchor(backend)

    def verify_anchor(
        self, case_id: str, backend: AnchorBackend | None = None
    ) -> bool:
        return self.get_case(case_id).verify_anchor(backend)


def legacy_cases_dir() -> Path:
    """Resolve the historic local cases storage root."""
    return Path(os.environ.get("SWF_DATA_DIR", "swf_data")) / "cases"
