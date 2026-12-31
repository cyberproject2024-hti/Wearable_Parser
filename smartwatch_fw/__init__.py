"""Smartwatch Evidence Analyser package public interface.

This module exposes the stable objects used by the desktop application and tests.
Evidence is preserved locally; this package does not claim universal device
acquisition or decryption capability.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .custody import (
    AnchorBackend,
    ChainVerification,
    LocalDemoAnchor,
    append_ledger_entry,
    atomic_copy_file,
    set_read_only,
    sha256_file,
    verify_chain_file,
)

VERSION = "0.4.0"
_ACQUISITION_METHODS = {
    "adb_host",
    "adb_pull",
    "adb_shell",
    "bugreport",
    "device_context",
    "device_listing",
    "ios_backup",
    "ios_health_export",
    "manual_upload",
    "user_export",
}


class EvidenceIntegrityError(ValueError):
    """Raised when stored evidence differs from its registered digest."""


class Case:
    """A local forensic case with evidence hashes and a hash-chained audit log.

    Parameters match the existing application calls:
        Case(case_id, examiner, authority, cases_directory)

    `examiner` identifies the submitting role/source (for example, "web-user"
    or "demo"). `authority` stores the supplied case reference. Neither field
    independently establishes legal authority or admissibility.
    """

    def __init__(self, case_id: str, examiner: str, authority: str,
                 cases_directory: str | Path):
        self.id = str(case_id)
        self.examiner = str(examiner or "unspecified")
        self.authority = str(authority or "unspecified")
        self.root = Path(cases_directory) / self.id
        is_new_case = not self.root.exists()
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "intake").mkdir(exist_ok=True)
        (self.root / "derived").mkdir(exist_ok=True)
        self.evidence: dict[str, dict[str, Any]] = {}
        self._custody_path = self.root / "custody.jsonl"
        self._load_evidence()
        self._prev_hash = self._last_hash()
        if is_new_case:
            self.log("CASE_CREATED", examiner=self.examiner)

    def _last_hash(self) -> str:
        if not self._custody_path.exists():
            return "0" * 64
        result = verify_chain_file(self._custody_path)
        if not result.valid:
            return result.head_hash
        return result.head_hash

    def _load_evidence(self) -> None:
        if not self._custody_path.is_file():
            return
        for line in self._custody_path.read_text(encoding="utf-8").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            action = event.get("action")
            details = event.get("details", event.get("detail", {}))
            if action not in {"INGEST", "evidence_registered"} or not isinstance(details, dict):
                continue
            path = details.get("source_path", details.get("path"))
            digest = event.get("artifact_sha256") or details.get("sha256")
            if not path or not digest:
                continue
            self.evidence[str(Path(path).resolve())] = {
                "name": details.get("name", Path(path).name),
                "path": str(Path(path).resolve()),
                "stored_path": details.get("stored_path"),
                "surface": details.get("surface", "other"),
                "acquisition_method": details.get(
                    "acquisition_method", "manual_upload"
                ),
                "bytes": details.get("bytes", details.get("size", 0)),
                "sha256": digest,
            }

    def log(self, action: str, **detail: Any) -> dict[str, Any]:
        """Append one canonical, timestamped, hash-chained event."""
        details = dict(detail)
        record = append_ledger_entry(
            self._custody_path,
            action=str(action),
            actor=str(details.get("actor", self.examiner)),
            case_id=self.id,
            artifact_id=details.get("artifact_id") or details.get("artifact"),
            artifact_sha256=(
                details.get("artifact_sha256")
                or details.get("sha256")
            ),
            details=details,
        )
        self._prev_hash = record["entry_hash"]
        return record

    def check_evidence_integrity(self, phase: str) -> dict[str, Any]:
        """Re-hash registered source and preserved files and record each result."""
        results = []
        checked_paths = set()
        for item in self.evidence.values():
            expected = item.get("sha256")
            stored_path = item.get("stored_path")
            if not stored_path and expected:
                stored_path = self.root / "evidence" / str(expected)
            candidates = (
                ("source", item.get("source_path") or item.get("path")),
                ("preserved", stored_path),
            )
            for location, raw_path in candidates:
                if not raw_path:
                    continue
                path = Path(raw_path)
                path_key = str(path.resolve())
                if path_key in checked_paths:
                    continue
                checked_paths.add(path_key)
                actual = None
                size = None
                error = None
                if not path.is_file():
                    result = "MISSING"
                else:
                    try:
                        actual, size = sha256_file(path)
                        result = "UNCHANGED" if actual == expected else "CHANGED"
                    except OSError as failure:
                        result = "CHECK_FAILED"
                        error = str(failure)
                self.log(
                    "EVIDENCE_HASH_CHECK",
                    artifact_id=item.get("name") or str(expected or path.name),
                    artifact_sha256=actual,
                    phase=phase,
                    result=result,
                    check_location=location,
                    path=str(path.resolve()),
                    expected_sha256=expected,
                    actual_sha256=actual,
                    bytes=size,
                    error=error,
                )
                results.append(result)

        if not results:
            status = "NO_EVIDENCE"
        elif "CHANGED" in results:
            status = "CHANGED"
        elif "CHECK_FAILED" in results:
            status = "CHECK_FAILED"
        elif "MISSING" in results:
            status = "MISSING"
        else:
            status = "UNCHANGED"
        return {"result": status, "checked": len(results)}

    def add_evidence(
        self,
        path: str | Path,
        surface: str = "other",
        derived_from: str | None = None,
        acquisition_method: str = "manual_upload",
    ) -> dict[str, Any]:
        """Register evidence and preserve a read-only content-addressed copy."""
        if acquisition_method not in _ACQUISITION_METHODS:
            raise ValueError(
                f"Unsupported evidence acquisition method: {acquisition_method}."
            )
        p = Path(path)
        if not p.is_file():
            self.log(
                "OPERATION_FAILED",
                operation="INGEST",
                source_path=str(p),
                reason="Evidence file does not exist.",
            )
            raise FileNotFoundError(f"Evidence file does not exist: {p}")
        resolved = str(p.resolve())
        digest, size = sha256_file(p)
        existing = self.evidence.get(resolved)
        if existing:
            if existing.get("sha256") != digest:
                self.log(
                    "MISMATCH",
                    artifact_id=existing.get("sha256"),
                    artifact_sha256=digest,
                    phase="evidence_re_registration",
                    expected_sha256=existing.get("sha256"),
                    actual_sha256=digest,
                    source_path=resolved,
                )
                raise EvidenceIntegrityError(
                    f"Evidence changed after ingest: {p.name} "
                    f"(expected {existing.get('sha256')}, found {digest})."
                )
            integrity = self.check_evidence_integrity("evidence_re_registration")
            if integrity["result"] != "UNCHANGED":
                raise EvidenceIntegrityError(
                    f"Registered evidence failed its hash check: {p.name} "
                    f"({integrity['result']})."
                )
            self.log(
                "EVIDENCE_ADDED",
                artifact_id=existing.get("sha256"),
                artifact_sha256=digest,
                name=p.name,
                source_path=resolved,
                stored_path=existing.get("stored_path"),
                evidence_integrity=integrity["result"],
                evidence_checked=integrity["checked"],
                re_registered=True,
            )
            return existing

        stored_path = self.root / "evidence" / digest
        stored_path.parent.mkdir(parents=True, exist_ok=True)
        if stored_path.exists():
            stored_digest, _ = sha256_file(stored_path)
            if stored_digest != digest:
                self.log(
                    "MISMATCH",
                    artifact_id=digest,
                    artifact_sha256=stored_digest,
                    phase="evidence_storage",
                    expected_sha256=digest,
                    actual_sha256=stored_digest,
                    stored_path=str(stored_path.resolve()),
                )
                raise EvidenceIntegrityError(
                    f"Content-addressed evidence is corrupt: {stored_path.name}."
                )
        else:
            atomic_copy_file(p, stored_path)
            stored_digest, stored_size = sha256_file(stored_path)
            if stored_digest != digest or stored_size != size:
                self.log(
                    "MISMATCH",
                    artifact_id=digest,
                    artifact_sha256=stored_digest,
                    phase="ingest_copy",
                    expected_sha256=digest,
                    actual_sha256=stored_digest,
                    expected_bytes=size,
                    actual_bytes=stored_size,
                    source_path=resolved,
                )
                raise EvidenceIntegrityError(
                    f"Evidence changed while being preserved: {p.name}."
                )
        set_read_only(stored_path)
        item = {
            "name": p.name,
            "path": resolved,
            "stored_path": str(stored_path.resolve()),
            "surface": str(surface or "other"),
            "acquisition_method": acquisition_method,
            "bytes": size,
            "sha256": digest,
        }
        if derived_from:
            item["derived_from"] = str(derived_from)
        self.evidence[resolved] = item
        self.log(
            "INGEST",
            artifact_id=digest,
            artifact_sha256=digest,
            name=p.name,
            path=resolved,
            source_path=resolved,
            stored_path=str(stored_path.resolve()),
            surface=item["surface"],
            acquisition_method=item["acquisition_method"],
            bytes=size,
            sha256=digest,
            derived_from=item.get("derived_from"),
        )
        integrity = self.check_evidence_integrity("evidence_upload")
        self.log(
            "EVIDENCE_ADDED",
            artifact_id=digest,
            artifact_sha256=digest,
            name=p.name,
            source_path=resolved,
            stored_path=str(stored_path.resolve()),
            evidence_integrity=integrity["result"],
            evidence_checked=integrity["checked"],
        )
        return item

    def verify_chain(self) -> ChainVerification:
        """Verify every ledger entry and report the first broken sequence."""
        return verify_chain_file(self._custody_path)

    def verify(self) -> bool:
        """Compatibility bool wrapper around :meth:`verify_chain`."""
        return self.verify_chain().valid

    def anchor(self, backend: AnchorBackend | None = None) -> dict[str, Any]:
        """Publish the current ledger head and record its receipt in the ledger."""
        selected_backend = backend or LocalDemoAnchor()
        verification = self.verify_chain()
        if not verification.valid:
            raise ValueError(
                f"Cannot anchor invalid custody ledger at entry "
                f"{verification.first_broken_sequence}: {verification.reason}"
            )
        receipt_path = self.root / "anchors" / f"{selected_backend.name}.jsonl"
        receipt = selected_backend.publish(verification.head_hash, receipt_path)
        return self.log(
            "ANCHOR",
            artifact_id=None,
            artifact_sha256=None,
            backend=selected_backend.name,
            head_hash=verification.head_hash,
            timestamp=receipt["timestamp"],
            proof=receipt["proof"],
            receipt_path=str(receipt_path.resolve()),
        )

    def verify_anchor(self, backend: AnchorBackend | None = None) -> bool:
        """Verify the latest recorded anchor receipt and the current chain."""
        verification = self.verify_chain()
        if not verification.valid:
            return False
        try:
            events = [
                json.loads(line)
                for line in self._custody_path.read_text(encoding="utf-8").splitlines()
            ]
        except (OSError, ValueError):
            return False
        anchors = [event for event in events if event.get("action") == "ANCHOR"]
        if not anchors:
            return False
        event = anchors[-1]
        details = event.get("details", {})
        if (
            event.get("previous_entry_hash") != details.get("head_hash")
        ):
            return False
        selected_backend = backend or (
            LocalDemoAnchor() if details.get("backend") == "local-demo" else None
        )
        return bool(
            selected_backend
            and selected_backend.name == details.get("backend")
            and selected_backend.verify(
                details,
                Path(details.get("receipt_path", self.root / "anchors-demo.jsonl")),
            )
        )


# Import the analysis pipeline only after VERSION and Case are defined. This
# ordering also allows report_pdf.py to import VERSION from this package.
from .analysis import AnalysisCancelled, Analyzer  # noqa: E402
from .profile import build_profile  # noqa: E402


def build_report(case, S, F, prof, outcome, tz, meta, R=None):
    """Build the HTML report through report.py.

    Kept as a small public wrapper for the desktop application.
    report.py remains a separate module from report_pdf.py: it owns the HTML
    report and shared conditional report model used by the desktop viewer and PDF.
    """
    from .report import build_report as _build_report
    return _build_report(case, S, F, prof, outcome, tz, meta, R)


__all__ = [
    "VERSION",
    "Case",
    "EvidenceIntegrityError",
    "ChainVerification",
    "LocalDemoAnchor",
    "Analyzer",
    "AnalysisCancelled",
    "build_profile",
    "build_report",
]
