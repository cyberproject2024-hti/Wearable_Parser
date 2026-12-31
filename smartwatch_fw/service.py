"""Frontend-neutral application workflows around the forensic engine."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from pathlib import PurePosixPath
import tempfile
from types import SimpleNamespace
from typing import Callable, Iterable

import pandas as pd

from . import Analyzer, EvidenceIntegrityError, VERSION
from .casestore import CaseStore
from .custody import (
    atomic_copy_file,
    atomic_write_bytes,
    atomic_write_text,
    set_read_only,
    sha256_file,
)
from .insights import build_insights
from .profile import build_profile, build_report_headline
from .report import build_report, build_report_model
from .report_pdf import build_pdf


def create_case(cases_dir: str | Path, examiner: str, authority: str,
                case_id: str | None = None):
    return CaseStore(cases_dir).create_case(case_id, examiner, authority)


def persist_uploads(case, uploads: Iterable[tuple[str, bytes]]) -> list[Path]:
    intake = case.root / "intake"
    intake.mkdir(exist_ok=True)
    paths = []
    for name, content in uploads:
        destination = intake / Path(name).name
        atomic_write_bytes(destination, bytes(content))
        case.add_evidence(destination)
        paths.append(destination)
    return paths


def record_generated_artifact(case, path, meta, action):
    artifact_path = Path(path)
    digest, size = sha256_file(artifact_path)
    case.log(
        action,
        artifact_id=artifact_path.name,
        artifact_sha256=digest,
        input_sha256=[
            item.get("sha256")
            for item in meta.get("input_evidence", [])
            if item.get("sha256")
        ],
        parser_version=meta.get("parser_version", VERSION),
        parameters=meta.get(
            "analysis_parameters",
            {
                "family": meta.get("family"),
                "interface": meta.get("interface"),
                "timezone": meta.get("tz"),
            },
        ),
        bytes=size,
    )
    return digest


def record_custody_action(case, action, **details):
    """Re-check registered evidence and append a hash-chained user-action event."""
    integrity = case.check_evidence_integrity(str(action))
    case.log(
        action,
        **{
            **details,
            "evidence_integrity": integrity["result"],
            "evidence_checked": integrity["checked"],
        },
    )
    return integrity


def _registered_inputs(case, files):
    registered = []
    for path in files:
        source = Path(path)
        key = str(source.resolve())
        item = case.evidence.get(key)
        if item is None:
            item = case.add_evidence(source)
        expected = item["sha256"]
        stored_path = item.get("stored_path")
        if not stored_path:
            stored_path = case.root / "evidence" / expected
            actual, _ = sha256_file(source)
            if actual != expected:
                case.log(
                    "MISMATCH",
                    artifact_id=expected,
                    artifact_sha256=actual,
                    phase="before_analysis",
                    expected_sha256=expected,
                    actual_sha256=actual,
                    source_path=str(source.resolve()),
                )
                raise EvidenceIntegrityError(
                    f"Evidence verification failed for {source.name}: "
                    f"expected {expected}, found {actual}."
                )
            atomic_copy_file(source, stored_path)
            stored_digest, _ = sha256_file(stored_path)
            if stored_digest != expected:
                case.log(
                    "MISMATCH",
                    artifact_id=expected,
                    artifact_sha256=stored_digest,
                    phase="legacy_evidence_preservation",
                    expected_sha256=expected,
                    actual_sha256=stored_digest,
                    source_path=str(source.resolve()),
                )
                raise EvidenceIntegrityError(
                    f"Evidence changed while being preserved: {source.name}."
                )
            set_read_only(stored_path)
            item["stored_path"] = str(stored_path.resolve())
        registered.append((source, item, Path(stored_path)))
    return registered


def _verify_inputs(case, registered, phase, working_files=()):
    failures = []
    work_by_source = {
        str(source.resolve()): work for source, work in working_files
    }
    for source, item, stored_path in registered:
        expected = item["sha256"]
        source_hash = None
        source_error = None
        if source.is_file():
            try:
                source_hash, _ = sha256_file(source)
            except OSError as failure:
                source_error = str(failure)
        try:
            actual, size = sha256_file(stored_path)
            error = None
        except OSError as failure:
            actual, size = None, None
            error = str(failure)
        work_file = work_by_source.get(str(source.resolve()))
        work_hash = None
        if work_file is not None:
            try:
                work_hash, _ = sha256_file(work_file)
            except OSError:
                pass
        source_verified = not source.is_file() or source_hash == expected
        verified = actual == expected and source_verified and not source_error and (
            work_file is None or work_hash == expected
        )
        action = "VERIFIED" if verified else "MISMATCH"
        case.log(
            action,
            artifact_id=expected,
            artifact_sha256=actual,
            phase=phase,
            expected_sha256=expected,
            actual_sha256=actual,
            source_sha256=source_hash,
            working_copy_sha256=work_hash,
            bytes=size,
            source_path=str(source.resolve()),
            stored_path=str(stored_path.resolve()),
            error=error,
            source_error=source_error,
        )
        if not verified:
            failures.append(source.name)
    if failures:
        names = ", ".join(failures)
        raise EvidenceIntegrityError(
            f"Evidence verification failed during {phase}: {names}. "
            "Analysis was refused or its results were discarded."
        )


def _safe_case_relative_path(case, value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise EvidenceIntegrityError("Acquisition metadata contains an invalid path.")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise EvidenceIntegrityError("Acquisition metadata contains an unsafe path.")
    resolved = case.root.joinpath(*relative.parts).resolve()
    root = case.root.resolve()
    if resolved == root or root not in resolved.parents:
        raise EvidenceIntegrityError("Acquisition metadata path escaped the case.")
    return resolved


def _package_inventory_sha256(entries):
    inventory = []
    for item in entries:
        digest = item.get("sha256")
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
    inventory.sort(key=lambda item: item["path"])
    return hashlib.sha256(
        json.dumps(
            inventory,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()


def _verify_acquisition_manifests(case, phase):
    ledger_path = case.root / "custody.jsonl"
    if not ledger_path.is_file():
        return
    links = {}
    try:
        records = [
            json.loads(line)
            for line in ledger_path.read_text(encoding="utf-8").splitlines()
        ]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceIntegrityError(
            f"Could not read acquisition custody links: {error}"
        ) from error

    for event in records:
        if not isinstance(event, dict):
            continue
        action = event.get("action")
        details = event.get("details", {})
        if action not in {
            "LIVE_ACQUISITION_MANIFEST",
            "LIVE_ACQUISITION_AUDIT_LINK",
        } or not isinstance(details, dict):
            continue
        acquisition_id = details.get("acquisition_id")
        if not acquisition_id:
            continue
        entry = links.setdefault(str(acquisition_id), {})
        for key in (
            "manifest_path",
            "manifest_sha256",
            "audit_path",
            "audit_log_sha256",
        ):
            value = details.get(key)
            if value:
                previous = entry.get(key)
                if previous and previous != value:
                    raise EvidenceIntegrityError(
                        f"Conflicting acquisition custody links for {acquisition_id}."
                    )
                entry[key] = value

    acquisition_root = case.root / "acquisitions"
    actual_manifests = (
        {
            str(path.resolve()): path
            for path in acquisition_root.rglob("manifest.json")
            if path.is_file()
        }
        if acquisition_root.is_dir()
        else {}
    )
    failures = {"changed": [], "missing": [], "added": [], "unlinked": []}
    for acquisition_id, link in links.items():
        raw_manifest_path = link.get("manifest_path")
        if not raw_manifest_path:
            continue
        try:
            manifest_path = _safe_case_relative_path(case, raw_manifest_path)
        except EvidenceIntegrityError:
            failures["unlinked"].append(acquisition_id)
            case.log(
                "ACQUISITION_MANIFEST_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="UNSAFE_PATH",
                manifest_path=raw_manifest_path,
            )
            continue
        if str(manifest_path) not in actual_manifests:
            failures["missing"].append(acquisition_id)
            case.log(
                "ACQUISITION_MANIFEST_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="MISSING",
                manifest_path=raw_manifest_path,
                expected_sha256=link.get("manifest_sha256"),
            )
            continue
        try:
            manifest_bytes = manifest_path.read_bytes()
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            actual_digest = hashlib.sha256(manifest_bytes).hexdigest()
            canonical_digest = hashlib.sha256(
                json.dumps(
                    manifest,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError) as error:
            failures["changed"].append(acquisition_id)
            case.log(
                "ACQUISITION_MANIFEST_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="CHECK_FAILED",
                manifest_path=raw_manifest_path,
                error=str(error),
            )
            continue
        expected_digest = link.get("manifest_sha256")
        verified = (
            isinstance(manifest, dict)
            and actual_digest == expected_digest
            and canonical_digest == expected_digest
            and manifest.get("acquisition_id") == acquisition_id
        )
        case.log(
            "ACQUISITION_MANIFEST_CHECK",
            acquisition_id=acquisition_id,
            phase=phase,
            result="UNCHANGED" if verified else "CHANGED",
            manifest_path=raw_manifest_path,
            expected_sha256=expected_digest,
            actual_sha256=actual_digest,
        )
        if not verified:
            failures["changed"].append(acquisition_id)
            continue

        audit_path_value = link.get("audit_path")
        expected_audit_hash = link.get("audit_log_sha256")
        if audit_path_value and expected_audit_hash:
            try:
                audit_path = _safe_case_relative_path(case, audit_path_value)
                actual_audit_hash, _ = sha256_file(audit_path)
                audit_verified = actual_audit_hash == expected_audit_hash
            except (EvidenceIntegrityError, OSError) as error:
                actual_audit_hash = None
                audit_verified = False
                audit_error = str(error)
            else:
                audit_error = None
            case.log(
                "ACQUISITION_AUDIT_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="UNCHANGED" if audit_verified else "CHANGED_OR_MISSING",
                audit_path=audit_path_value,
                expected_sha256=expected_audit_hash,
                actual_sha256=actual_audit_hash,
                error=audit_error,
            )
            if not audit_verified:
                failures["changed"].append(f"{acquisition_id}:audit")

        package_path = manifest.get("package_path")
        try:
            package_root = _safe_case_relative_path(case, package_path)
        except EvidenceIntegrityError:
            failures["unlinked"].append(acquisition_id)
            continue
        manifest_files = manifest.get("files")
        if not isinstance(manifest_files, list):
            failures["changed"].append(acquisition_id)
            continue
        expected_files = {}
        for item in manifest_files:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                failures["changed"].append(acquisition_id)
                continue
            relative_path = item["path"]
            relative = PurePosixPath(relative_path)
            if (
                "\\" in relative_path
                or relative.is_absolute()
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
            ):
                failures["unlinked"].append(acquisition_id)
                continue
            expected_files[relative.as_posix()] = item
        actual_files = {}
        if package_root.is_dir():
            for path in package_root.rglob("*"):
                if path.is_symlink():
                    failures["unlinked"].append(acquisition_id)
                    continue
                if path.is_file():
                    actual_files[path.relative_to(package_root).as_posix()] = path
        actual_file_data = {}
        for relative_path, path in sorted(actual_files.items()):
            try:
                actual_hash, size = sha256_file(path)
            except OSError as failure:
                actual_file_data[relative_path] = (None, None, str(failure))
            else:
                actual_file_data[relative_path] = (actual_hash, size, None)
        for relative_path in sorted(set(expected_files) - set(actual_files)):
            failures["missing"].append(f"{acquisition_id}:{relative_path}")
            case.log(
                "ACQUISITION_FILE_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="MISSING",
                path=relative_path,
                expected_sha256=expected_files[relative_path].get("sha256_intake"),
            )
        for relative_path in sorted(set(actual_files) - set(expected_files)):
            failures["added"].append(f"{acquisition_id}:{relative_path}")
            case.log(
                "ACQUISITION_FILE_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="ADDED",
                path=relative_path,
            )
        for relative_path in sorted(set(expected_files) & set(actual_files)):
            expected_hash = expected_files[relative_path].get(
                "sha256_intake"
            ) or expected_files[relative_path].get("sha256_host")
            actual_hash, size, error = actual_file_data[relative_path]
            verified_file = actual_hash == expected_hash and error is None
            case.log(
                "ACQUISITION_FILE_CHECK",
                acquisition_id=acquisition_id,
                phase=phase,
                result="UNCHANGED" if verified_file else "CHANGED",
                path=relative_path,
                expected_sha256=expected_hash,
                actual_sha256=actual_hash,
                bytes=size,
                error=error,
            )
            if not verified_file:
                failures["changed"].append(f"{acquisition_id}:{relative_path}")

        expected_package_hash = manifest.get("package_sha256")
        expected_package_inventory_hash = _package_inventory_sha256(
            [
                {
                    "path": relative_path,
                    "bytes": item.get("bytes"),
                    "sha256": item.get("sha256_intake")
                    or item.get("sha256_host"),
                }
                for relative_path, item in expected_files.items()
            ]
        )
        actual_package_hash = _package_inventory_sha256(
            [
                {
                    "path": relative_path,
                    "bytes": size,
                    "sha256": digest,
                }
                for relative_path, (digest, size, error) in actual_file_data.items()
                if error is None
            ]
        )
        if expected_package_hash is None:
            package_result = "NOT_CHECKED"
        elif (
            not isinstance(expected_package_hash, str)
            or len(expected_package_hash) != 64
            or expected_package_inventory_hash != expected_package_hash
            or actual_package_hash is None
        ):
            package_result = "CHANGED"
        else:
            package_result = (
                "UNCHANGED"
                if actual_package_hash == expected_package_hash
                else "CHANGED"
            )
        case.log(
            "ACQUISITION_PACKAGE_HASH_CHECK",
            acquisition_id=acquisition_id,
            phase=phase,
            result=package_result,
            expected_sha256=expected_package_hash,
            actual_sha256=actual_package_hash,
            file_count=len(actual_file_data),
        )
        if package_result == "CHANGED":
            failures["changed"].append(f"{acquisition_id}:package")

    linked_manifest_paths = set()
    for link in links.values():
        if not link.get("manifest_path"):
            continue
        try:
            linked_manifest_paths.add(
                str(_safe_case_relative_path(case, link["manifest_path"]))
            )
        except EvidenceIntegrityError:
            continue
    for actual_path in actual_manifests:
        if actual_path not in linked_manifest_paths:
            failures["unlinked"].append(actual_path)

    if any(failures.values()):
        summary = ", ".join(
            f"{category}={len(items)}"
            for category, items in failures.items()
            if items
        )
        raise EvidenceIntegrityError(
            f"Live acquisition integrity verification failed during {phase}: "
            f"{summary}."
        )


def _report_custody_snapshot(case, registered):
    ledger_path = case.root / "custody.jsonl"
    try:
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise EvidenceIntegrityError(
            f"Could not read the custody ledger for the report: {error}"
        ) from error

    records = []
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)

    def details_for(record):
        details = record.get("details", record.get("detail", {}))
        return details if isinstance(details, dict) else {}

    verification = case.verify_chain()
    chain_result = "MATCH" if verification.valid else "MISMATCH"
    case_id = next(
        (
            record.get("case_id")
            for record in records
            if record.get("case_id")
        ),
        "Not recorded",
    )
    ledger_events = []
    for record in records:
        details = details_for(record)
        artifact_hash = record.get("artifact_sha256")
        ledger_events.append(
            {
                "Time": record.get("timestamp", "Not recorded"),
                "Action": record.get("action", "Not recorded"),
                "Artifact hash prefix": (
                    str(artifact_hash)[:12] if artifact_hash else "Not recorded"
                ),
                "Result": details.get(
                    "result", details.get("status", details.get("phase", "Recorded"))
                ),
            }
        )
    examiner = next(
        (
            details_for(record).get("examiner")
            for record in records
            if record.get("action") == "CASE_CREATED"
            and details_for(record).get("examiner")
        ),
        "Not recorded",
    )

    def resolved_source(value):
        if not isinstance(value, str) or not value:
            return None
        return str(Path(value).resolve())

    ingests = {}
    for record in records:
        if record.get("action") not in {"INGEST", "evidence_registered"}:
            continue
        details = details_for(record)
        source_path = resolved_source(
            details.get("source_path") or details.get("path")
        )
        if source_path:
            ingests[source_path] = {
                "evidence_id": (
                    record.get("artifact_sha256")
                    or details.get("sha256")
                    or "Not recorded"
                ),
                "acquisition_method": details.get(
                    "acquisition_method", "manual_upload"
                ),
                "sha256_intake": (
                    record.get("artifact_sha256") or details.get("sha256")
                ),
                "name": details.get("name", Path(source_path).name),
            }

    def checkpoint_hash(action_names, phase, source_path):
        for record in reversed(records):
            details = details_for(record)
            if (
                record.get("action") in action_names
                and details.get("phase") == phase
                and resolved_source(details.get("source_path")) == source_path
            ):
                return details.get("actual_sha256")
        return None

    package_checks = {}
    file_checks = {}
    manifest_links = {}
    acquisition_results = {}
    for record in records:
        action = record.get("action")
        details = details_for(record)
        acquisition_id = details.get("acquisition_id")
        if (
            action in {"LIVE_ACQUISITION_MANIFEST", "LIVE_ACQUISITION_AUDIT_LINK"}
            and acquisition_id
            and details.get("manifest_path")
        ):
            manifest_links[str(acquisition_id)] = {
                "manifest_path": details.get("manifest_path"),
                "manifest_sha256": details.get("manifest_sha256"),
            }
        elif action == "ACQUISITION_PACKAGE_HASH_CHECK" and acquisition_id:
            package_checks[(str(acquisition_id), details.get("phase"))] = details
        elif action == "ACQUISITION_FILE_CHECK" and acquisition_id:
            file_checks[
                (str(acquisition_id), details.get("path"), details.get("phase"))
            ] = details
        elif action == "LIVE_ACQUISITION_RESULT":
            result_details = details.get("details", {})
            if isinstance(result_details, dict) and result_details.get("acquisition_id"):
                acquisition_results[
                    str(result_details["acquisition_id"])
                ] = {
                    "status": details.get("status"),
                    "message": details.get("message"),
                    "details": result_details,
                }

    live_acquisitions = []
    summary_rows = []
    file_rows = []
    live_source_paths = set()
    live_methods = {"live_adb", "live_ios_backup"}
    for acquisition_id, link in sorted(manifest_links.items()):
        manifest_path_value = link.get("manifest_path")
        if not manifest_path_value:
            continue
        manifest_path = _safe_case_relative_path(case, manifest_path_value)
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise EvidenceIntegrityError(
                f"Could not read acquisition manifest for report {acquisition_id}: {error}"
            ) from error
        if not isinstance(manifest, dict):
            raise EvidenceIntegrityError(
                f"Acquisition manifest for report {acquisition_id} is not an object."
            )

        method = manifest.get("acquisition_method", "Not recorded")
        manifest_files = manifest.get("files", [])
        if not isinstance(manifest_files, list):
            manifest_files = []
        package_root = _safe_case_relative_path(case, manifest.get("package_path"))
        for item in manifest_files:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                continue
            relative_path = PurePosixPath(item["path"])
            source_path = str(
                package_root.joinpath(*relative_path.parts).resolve()
            )
            live_source_paths.add(source_path)
            intake = ingests.get(source_path, {}).get("sha256_intake") or (
                item.get("sha256_intake") or item.get("sha256_host")
            )
            analysis_check = file_checks.get(
                (acquisition_id, relative_path.as_posix(), "before_analysis"), {}
            )
            report_check = file_checks.get(
                (acquisition_id, relative_path.as_posix(), "before_report"), {}
            )
            before_analysis = analysis_check.get("actual_sha256")
            at_report = report_check.get("actual_sha256")
            file_result = _hash_checkpoint_result(
                intake, before_analysis, at_report, chain_result
            )
            file_rows.append(
                {
                    "Evidence ID": ingests.get(source_path, {}).get(
                        "evidence_id", intake or "Not recorded"
                    ),
                    "Source file": relative_path.as_posix(),
                    "Acquisition method": item.get(
                        "acquisition_method", "Not recorded"
                    ),
                    "SHA-256 at intake": intake or "Not recorded",
                    "SHA-256 before analysis": before_analysis or "Not recorded",
                    "SHA-256 at report generation": at_report or "Not recorded",
                    "Result": file_result,
                }
            )

        if method not in live_methods:
            continue

        device = manifest.get("device", {})
        if not isinstance(device, dict):
            device = {}
        device_fields = (
            "device_id",
            "manufacturer",
            "model",
            "os_version",
            "android_sdk",
            "trusted",
            "locked",
            "rooted",
            "jailbroken",
            "backup_encrypted",
            "wearable_os_version",
        )
        device_summary = {
            key: device[key]
            for key in device_fields
            if key in device and device[key] not in (None, "")
        }
        raw_app_presence = device.get("companion_apps", [])
        if not isinstance(raw_app_presence, list):
            raw_app_presence = []
        app_presence = [
            {
                key: app[key]
                for key in (
                    "package",
                    "version",
                    "debuggable",
                    "run_as_preflight",
                    "preflight_error",
                )
                if key in app and app[key] not in (None, "")
            }
            for app in raw_app_presence
            if isinstance(app, dict)
        ]
        selected_options = manifest.get("selected_options", {})
        if not isinstance(selected_options, dict):
            selected_options = {}
        searched_locations = []
        access_results = []
        command_failures = {}
        for item in manifest_files:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                continue
            relative_path = PurePosixPath(item["path"])
            file_path = package_root.joinpath(*relative_path.parts)
            if item.get("acquisition_method") == "device_listing":
                try:
                    listing = json.loads(file_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                    access_results.append(
                        {
                            "location": item.get("source_path", relative_path.as_posix()),
                            "status": "ERROR",
                            "reason": str(error),
                        }
                    )
                else:
                    if isinstance(listing, dict):
                        searched_locations.append(
                            {
                                "location": listing.get(
                                    "remote_root", item.get("source_path", "Not recorded")
                                ),
                                "command": item.get("source_path"),
                                "status": listing.get("status", "Not recorded"),
                                "reason": listing.get("error"),
                            }
                        )
            elif item.get("acquisition_method") == "device_context":
                try:
                    context = json.loads(file_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                    access_results.append(
                        {
                            "location": relative_path.as_posix(),
                            "status": "ERROR",
                            "reason": str(error),
                        }
                    )
                else:
                    if isinstance(context, dict):
                        for package, areas in (
                            context.get("android_data_access", {}) or {}
                        ).items():
                            if isinstance(areas, dict):
                                for area, status in areas.items():
                                    access_results.append(
                                        {
                                            "location": f"{package}:{area}",
                                            "status": str(status),
                                            "reason": None,
                                        }
                                    )
                        context_apps = context.get(
                            "smartwatch_companion_packages", []
                        )
                        if isinstance(context_apps, list):
                            app_presence = [
                                {
                                    key: app[key]
                                    for key in (
                                        "package",
                                        "version",
                                        "debuggable",
                                        "run_as_preflight",
                                        "preflight_error",
                                    )
                                    if key in app and app[key] not in (None, "")
                                }
                                for app in context_apps
                                if isinstance(app, dict)
                            ]
                        failures = context.get("adb_command_failures", {})
                        if isinstance(failures, dict):
                            command_failures.update(failures)
        if (
            selected_options.get("health_domains_only")
            and not searched_locations
        ):
            searched_locations.append(
                {
                    "location": "Encrypted iOS backup: Health-related domains",
                    "status": "selected",
                    "reason": None,
                }
            )

        result_record = acquisition_results.get(acquisition_id, {})
        live_acquisitions.append(
            {
                "acquisition_id": acquisition_id,
                "acquisition_method": method,
                "captured_at_utc": manifest.get("captured_at_utc"),
                "timezone": manifest.get("timezone"),
                "device": device_summary,
                "selected_options": selected_options,
                "files": [
                    {
                        key: item.get(key)
                        for key in ("path", "source_path", "acquisition_method", "bytes")
                    }
                    for item in manifest_files
                    if isinstance(item, dict)
                ],
                "searched_locations": searched_locations,
                "access_results": access_results,
                "command_failures": command_failures,
                "app_presence": app_presence,
                "app_presence_selected": (
                    "companion_apps" in device
                    or bool(selected_options.get("include_device_context"))
                ),
                "limitations": manifest.get("limitations", []),
                "acquisition_status": result_record.get("status"),
                "acquisition_message": result_record.get("message"),
            }
        )

        intake_package_hash = manifest.get("package_sha256")
        before_package_check = package_checks.get(
            (acquisition_id, "before_analysis"), {}
        )
        report_package_check = package_checks.get(
            (acquisition_id, "before_report"), {}
        )
        before_package_hash = before_package_check.get("actual_sha256")
        report_package_hash = report_package_check.get("actual_sha256")
        package_result = _hash_checkpoint_result(
            intake_package_hash,
            before_package_hash,
            report_package_hash,
            chain_result,
        )
        summary_rows.append(
            {
                "Case ID": case_id,
                "Evidence ID": acquisition_id,
                "Examiner": examiner,
                "Acquisition method": method,
                "Acquisition time": manifest.get("captured_at_utc") or "Not recorded",
                "Timezone": manifest.get("timezone") or "Not recorded",
                "Source device": _source_device_label(device_summary),
                "File count": len(manifest_files),
                "Package inventory SHA-256 at intake": intake_package_hash or "Not recorded",
                "Package inventory SHA-256 before analysis": before_package_hash or "Not recorded",
                "Package inventory SHA-256 at report generation": report_package_hash or "Not recorded",
                "Result": package_result,
                "Custody log entries": len(lines),
            }
        )

    registered_paths = {str(source.resolve()) for source, _, _ in registered}
    for source_path, item in ingests.items():
        if source_path not in registered_paths or source_path in live_source_paths:
            continue
        intake = item.get("sha256_intake")
        before_analysis = checkpoint_hash(
            {"VERIFIED", "MISMATCH"}, "before_analysis", source_path
        )
        at_report = checkpoint_hash(
            {"VERIFIED", "MISMATCH"},
            "before_report_generation",
            source_path,
        )
        result = _hash_checkpoint_result(
            intake, before_analysis, at_report, chain_result
        )
        file_rows.append(
            {
                "Evidence ID": item.get("evidence_id", "Not recorded"),
                "Source file": item.get("name", Path(source_path).name),
                "Acquisition method": item.get(
                    "acquisition_method", "manual_upload"
                ),
                "SHA-256 at intake": intake or "Not recorded",
                "SHA-256 before analysis": before_analysis or "Not recorded",
                "SHA-256 at report generation": at_report or "Not recorded",
                "Result": result,
            }
        )
        summary_rows.append(
            {
                "Case ID": case_id,
                "Evidence ID": item.get("evidence_id", "Not recorded"),
                "Examiner": examiner,
                "Acquisition method": item.get(
                    "acquisition_method", "manual_upload"
                ),
                "Acquisition time": "Not recorded",
                "Timezone": "Not recorded",
                "Source device": "Not recorded",
                "File count": 1,
                "Package inventory SHA-256 at intake": "Not recorded",
                "Package inventory SHA-256 before analysis": "Not recorded",
                "Package inventory SHA-256 at report generation": "Not recorded",
                "Result": result,
                "Custody log entries": len(lines),
            }
        )

    if not summary_rows:
        summary_rows.append(
            {
                "Case ID": case_id,
                "Evidence ID": "Not recorded",
                "Examiner": examiner,
                "Acquisition method": "Not recorded",
                "Acquisition time": "Not recorded",
                "Timezone": "Not recorded",
                "Source device": "Not recorded",
                "File count": "Not recorded",
                "Package inventory SHA-256 at intake": "Not recorded",
                "Package inventory SHA-256 before analysis": "Not recorded",
                "Package inventory SHA-256 at report generation": "Not recorded",
                "Result": chain_result,
                "Custody log entries": len(lines),
            }
        )

    return {
        "case_id": case_id,
        "examiner": examiner,
        "custody_chain_result": chain_result,
        "custody_entry_count": len(lines),
        "ledger_events": ledger_events,
        "summary_rows": summary_rows,
        "file_rows": file_rows,
        "live_acquisitions": live_acquisitions,
    }


def _hash_checkpoint_result(intake, before_analysis, at_report, chain_result):
    checkpoints = (intake, before_analysis, at_report)
    if chain_result == "MISMATCH":
        return "MISMATCH"
    if not intake:
        return "NOT_CHECKED"
    if any(value and value != intake for value in checkpoints):
        return "MISMATCH"
    if all(checkpoints):
        return "MATCH"
    return "NOT_CHECKED"


def _source_device_label(device):
    values = [
        device.get(key)
        for key in ("manufacturer", "model", "device_id")
        if device.get(key) not in (None, "", "Not recorded")
    ]
    return " · ".join(map(str, values)) if values else "Not recorded"


def run_analysis(case, files, family, interface, timezone, progress=None,
                 should_cancel: Callable[[], bool] | None = None):
    files = [Path(path) for path in files]
    _verify_acquisition_manifests(case, "before_analysis")
    registered = _registered_inputs(case, files)
    record_custody_action(
        case,
        "ANALYSIS_STARTED",
        files=[source.name for source, _, _ in registered],
        family=family,
        interface=interface,
        timezone=timezone,
    )
    _verify_inputs(case, registered, "before_analysis")

    working_files = []
    with tempfile.TemporaryDirectory(prefix="wearable-analysis-") as working_dir:
        working_root = Path(working_dir)
        for index, (source, item, stored_path) in enumerate(registered):
            destination = working_root / f"{index:04d}" / source.name
            atomic_copy_file(stored_path, destination)
            work_hash, _ = sha256_file(destination)
            if work_hash != item["sha256"]:
                case.log(
                    "MISMATCH",
                    artifact_id=item["sha256"],
                    artifact_sha256=work_hash,
                    phase="before_analysis_working_copy",
                    expected_sha256=item["sha256"],
                    actual_sha256=work_hash,
                    source_path=str(source.resolve()),
                )
                raise EvidenceIntegrityError(
                    f"Working-copy verification failed for {source.name}; "
                    "analysis was refused."
                )
            working_files.append((source, destination))
            case.evidence[str(destination.resolve())] = {
                **item,
                "path": str(destination.resolve()),
                "source_path": str(source.resolve()),
            }

        analyzer = Analyzer(
            case, interface, timezone, progress=progress, should_cancel=should_cancel
        )
        try:
            outcome, samples, findings, profile = analyzer.run(
                [working for _, working in working_files]
            )
        finally:
            try:
                _verify_inputs(case, registered, "after_analysis", working_files)
            finally:
                for _, working in working_files:
                    case.evidence.pop(str(working.resolve()), None)

    _verify_inputs(case, registered, "before_report_generation")
    _verify_acquisition_manifests(case, "before_report")
    custody_snapshot = _report_custody_snapshot(case, registered)
    chain_verification = case.verify_chain()

    meta = {
        "case_id": case.id,
        "family": family,
        "interface": interface,
        "files": [path.name for path in files],
        "input_evidence": [
            {
                "name": item["name"],
                "bytes": item["bytes"],
                "sha256": item["sha256"],
            }
            for _, item, _ in registered
        ],
        "status": outcome["overall"]["status"],
        "headline": outcome["overall"]["headline"],
        "tz": timezone,
        "parser_version": VERSION,
        "analysis_parameters": {
            "family": family,
            "interface": interface,
            "timezone": timezone,
        },
        "live_acquisitions": custody_snapshot["live_acquisitions"],
        "custody_summary": {
            "integrity_status": (
                "MATCH" if chain_verification.valid else "MISMATCH"
            ),
            "chain_head_hash": chain_verification.head_hash,
            "entry_count": chain_verification.entries_checked,
            "ledger_events": custody_snapshot["ledger_events"],
            "report_snapshot": custody_snapshot,
            "anchor_status": (
                "Anchor receipt verified"
                if case.verify_anchor()
                else "Not anchored or anchor not verified"
            ),
            "anchoring_limit": (
                "Anchoring can show that a log existed unchanged at its anchor time; "
                "it does NOT prove evidence was authentic when acquired. The local "
                "demo anchor is not an external timestamp proof."
            ),
        },
    }
    insights = build_insights(samples, findings, profile, timezone)
    html = build_report(case, samples, findings, profile, outcome, timezone, meta, insights)
    CaseStore(case.root.parent).save(case, samples, findings, outcome, meta, html)
    try:
        pdf = build_pdf(
            case, samples, findings, profile, outcome, timezone, meta, insights
        )
        atomic_write_bytes(case.root / "report.pdf", pdf)
    except Exception as error:
        case.log("pdf_failed", technical=str(error))
        atomic_write_text(case.root / "pdf_error.txt", str(error))

    for filename in ("samples.csv.gz", "findings.csv", "outcome.json", "meta.json"):
        record_generated_artifact(
            case, case.root / filename, meta, action="OUTPUT_HASH"
        )
    for filename in ("report.html", "report.pdf"):
        report_path = case.root / filename
        if not report_path.is_file():
            continue
        record_generated_artifact(
            case, report_path, meta, action="REPORT_GENERATED"
        )
    record_custody_action(
        case,
        "analysis_complete",
        status=meta["status"],
    )
    return meta


def load_analysis(case_id: str, cases_dir: str | Path, fallback_timezone: str):
    store = CaseStore(cases_dir)
    meta, samples, findings, outcome, saved_html = store.load(case_id)
    timezone = meta.get("tz", fallback_timezone)
    profile = build_profile(samples, findings, timezone)
    custody = store.custody(case_id)
    evidence = {}
    for event in custody:
        if not isinstance(event, dict) or event.get("action") not in {
            "INGEST",
            "evidence_registered",
        }:
            continue
        details = event.get("details", event.get("detail", {}))
        if not isinstance(details, dict):
            continue
        evidence_path = (
            details.get("path")
            or details.get("source_path")
            or details.get("name")
        )
        if evidence_path:
            evidence[str(evidence_path)] = details
    report_case = SimpleNamespace(id=case_id, evidence=evidence)
    insights = build_insights(samples, findings, profile, timezone)
    sections = build_report_model(
        report_case, samples, findings, profile, outcome, timezone, meta, insights
    )
    html = build_report(
        report_case, samples, findings, profile, outcome, timezone, meta, insights
    )
    return {
        "meta": meta,
        "samples": samples,
        "findings": findings,
        "outcome": outcome,
        "saved_html": saved_html,
        "timezone": timezone,
        "profile": profile,
        "insights": insights,
        "sections": sections,
        "html": html,
        "report_case": report_case,
    }


def build_participant_window_analysis(
    analysis: dict,
    participant_id: str,
    start: str,
    end: str,
) -> dict:
    """Build a report scoped to the selected time window and labeled by the user."""
    timezone = analysis["timezone"]
    participant_id = str(participant_id).strip()
    if not participant_id:
        raise ValueError("Enter a participant ID.")

    samples = analysis["samples"].copy()

    participant_ids = pd.Series(dtype="string")
    if "participant_id" in samples.columns:
        participant_ids = (
            samples["participant_id"].dropna().astype("string").str.strip()
        )
        participant_ids = participant_ids[participant_ids.ne("")]
    evidence_has_participant_ids = not participant_ids.empty

    def as_utc(value: str, label: str) -> pd.Timestamp:
        try:
            timestamp = pd.Timestamp(value)
            if pd.isna(timestamp):
                raise ValueError
            if timestamp.tzinfo is None:
                timestamp = timestamp.tz_localize(
                    timezone, ambiguous="raise", nonexistent="raise"
                )
            return timestamp.tz_convert("UTC")
        except (TypeError, ValueError, OverflowError) as error:
            raise ValueError(
                f"Enter a valid {label} date and time in {timezone}."
            ) from error

    start_utc = as_utc(start, "start")
    end_utc = as_utc(end, "end")
    if start_utc > end_utc:
        raise ValueError("The start date and time must not be later than the end.")

    timestamps = pd.to_datetime(samples["ts"], utc=True, errors="coerce")
    selected = timestamps.between(start_utc, end_utc, inclusive="both")
    outside_window_counts = (
        samples.loc[~selected]
        .groupby("artifact")
        .size()
        .astype(int)
        .to_dict()
        if "artifact" in samples.columns
        else {}
    )
    scoped_samples = samples.loc[selected].copy().reset_index(drop=True)
    findings = analysis["findings"].copy()
    profile = build_profile(scoped_samples, findings, timezone)
    outcome = deepcopy(analysis["outcome"])
    participant_text = f"user-designated participant ID {participant_id} (report label only; not matched against evidence)"
    if not evidence_has_participant_ids:
        participant_text += "; the evidence contains no participant identifiers"
    scope_headline = {
        "participant_text": participant_text,
    }
    overall = build_report_headline(scoped_samples, profile, scope=scope_headline)
    outcome["overall"] = overall
    counts = scoped_samples.groupby("artifact").size().to_dict()
    for determination in outcome.get("determinations", []):
        count = int(counts.get(determination.get("artifact"), 0))
        determination["samples_in_scope"] = count
        if determination.get("status") == "DATA_EXTRACTED":
            determination["headline"] = (
                f"{count} normalized sample(s) within the selected window."
            )

    scope = {
        "participant_id": participant_id,
        "participant_text": participant_text,
        "participant_identifiers_present": evidence_has_participant_ids,
        "start_utc": start_utc.isoformat(),
        "end_utc": end_utc.isoformat(),
        "start_local": start_utc.tz_convert(timezone).strftime("%Y-%m-%d %H:%M:%S"),
        "end_local": end_utc.tz_convert(timezone).strftime("%Y-%m-%d %H:%M:%S"),
        "timezone": timezone,
        "outside_window_counts": outside_window_counts,
    }
    meta = dict(analysis["meta"])
    meta["scope"] = scope
    insights = build_insights(scoped_samples, findings, profile, timezone)
    sections = build_report_model(
        analysis["report_case"],
        scoped_samples,
        findings,
        profile,
        outcome,
        timezone,
        meta,
        insights,
    )
    html = build_report(
        analysis["report_case"],
        scoped_samples,
        findings,
        profile,
        outcome,
        timezone,
        meta,
        insights,
    )
    return {
        **analysis,
        "meta": meta,
        "samples": scoped_samples,
        "findings": findings,
        "outcome": outcome,
        "profile": profile,
        "insights": insights,
        "sections": sections,
        "html": html,
        "scope": scope,
    }


def build_pdf_for_analysis(analysis: dict) -> bytes:
    return build_pdf(
        analysis["report_case"],
        analysis["samples"],
        analysis["findings"],
        analysis["profile"],
        analysis["outcome"],
        analysis["timezone"],
        analysis["meta"],
        analysis["insights"],
    )
