"""Frontend-neutral application workflows around the forensic engine."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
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
from .demo_tools import prepare_fitbit_demo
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


def prepare_demo_case(cases_dir: str | Path, demo_dir: str | Path):
    store = CaseStore(cases_dir)
    case = store.create_case(
        examiner="demo",
        authority="DEMO - public Kaggle FitBit Fitness Tracker Data (CC0)",
    )
    participant_id, files, source_paths, excluded_paths = prepare_fitbit_demo(
        demo_dir, case.root / "intake" / "demo_single_participant"
    )
    source_files = [str(path) for path in source_paths]
    for source in source_files:
        case.add_evidence(source, "cloud")
    case.log(
        "demo_single_participant_filter",
        participant_id=participant_id,
        source_files=source_files,
        derived_files=[str(path) for path in files],
        excluded_files=[
            {"path": str(path), "reason": "participant identifier unavailable"}
            for path in excluded_paths
        ],
        note="Only records carrying the selected participant identifier were analysed.",
    )
    return case, participant_id, files, source_paths, excluded_paths


def run_analysis(case, files, family, interface, timezone, progress=None,
                 should_cancel: Callable[[], bool] | None = None):
    files = [Path(path) for path in files]
    registered = _registered_inputs(case, files)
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

    ledger_events = []
    ledger_path = case.root / "custody.jsonl"
    if ledger_path.is_file():
        try:
            for line in ledger_path.read_text(encoding="utf-8").splitlines():
                record = json.loads(line)
                artifact_hash = record.get("artifact_sha256")
                details = record.get("details") if isinstance(record.get("details"), dict) else {}
                ledger_events.append({
                    "Time": record.get("timestamp", "unavailable"),
                    "Action": record.get("action", "unavailable"),
                    "Artifact hash prefix": (
                        str(artifact_hash)[:12] if artifact_hash else "–"
                    ),
                    "Result": str(details.get("result", "Recorded")),
                })
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            ledger_events = []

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
        "custody_summary": {
            "integrity_status": "VERIFIED",
            "chain_head_hash": case.verify_chain().head_hash,
            "entry_count": case.verify_chain().entries_checked,
            "ledger_events": ledger_events,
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
    case.log("analysis_complete", status=meta["status"])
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
    """Build a report and dashboard view scoped to one participant and time window."""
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
    if evidence_has_participant_ids:
        selected &= samples["participant_id"].astype("string").str.strip().eq(participant_id)
    scoped_samples = samples.loc[selected].copy().reset_index(drop=True)
    findings = analysis["findings"].copy()
    profile = build_profile(scoped_samples, findings, timezone)
    outcome = deepcopy(analysis["outcome"])
    participant_text = (
        f"user-designated participant ID {participant_id}"
        if evidence_has_participant_ids
        else "the supplied ID is a label; the evidence contains no participant identifiers"
    )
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
