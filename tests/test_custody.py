import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from PySide6.QtWidgets import QMessageBox

from desktop.pages.analysis_page import AnalysisPage
from smartwatch_fw import EvidenceIntegrityError, VERSION
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw import service


def _csv(path):
    path.write_text(
        "timestamp,heart_rate\n2024-01-01T08:00:00Z,70\n",
        encoding="utf-8",
    )
    return path


def _records(case):
    return [
        json.loads(line)
        for line in (case.root / "custody.jsonl").read_text(encoding="utf-8").splitlines()
    ]


def test_ingest_hashes_and_preserves_read_only_content_addressed_original(tmp_path):
    source = _csv(tmp_path / "source.csv")
    case = CaseStore(tmp_path / "cases").create_case("ingest", "examiner", "reference")

    item = case.add_evidence(source)

    expected = hashlib.sha256(source.read_bytes()).hexdigest()
    stored = Path(item["stored_path"])
    events = _records(case)
    created = next(event for event in events if event["action"] == "CASE_CREATED")
    ingest = next(event for event in events if event["action"] == "INGEST")
    assert created["details"]["examiner"] == "examiner"
    assert item["sha256"] == expected
    assert item["acquisition_method"] == "manual_upload"
    assert stored.name == expected
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == expected
    assert not stored.stat().st_mode & stat.S_IWRITE
    assert ingest["artifact_sha256"] == expected
    assert ingest["details"]["name"] == source.name
    assert ingest["details"]["bytes"] == source.stat().st_size
    assert ingest["details"]["source_path"] == str(source.resolve())
    assert ingest["details"]["acquisition_method"] == "manual_upload"


def test_add_evidence_persists_live_acquisition_method(tmp_path):
    source = _csv(tmp_path / "export.csv")
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("method", "examiner", "reference")

    item = case.add_evidence(source, acquisition_method="user_export")
    reloaded = store.get_case("method")

    ingest = next(
        event for event in _records(case) if event["action"] == "INGEST"
    )
    assert item["acquisition_method"] == "user_export"
    assert ingest["details"]["acquisition_method"] == "user_export"
    assert reloaded.evidence[str(source.resolve())]["acquisition_method"] == "user_export"


def test_evidence_hash_checks_record_changed_sources_and_unchanged_preserved_copy(
    tmp_path,
):
    source = _csv(tmp_path / "source.csv")
    case = CaseStore(tmp_path / "cases").create_case(
        "hash-monitor", "examiner", "reference"
    )
    item = case.add_evidence(source)
    source.write_text(
        "timestamp,heart_rate\n2024-01-01T08:00:00Z,99\n",
        encoding="utf-8",
    )

    result = case.check_evidence_integrity("after_source_edit")

    checks = [
        event for event in _records(case)
        if event["action"] == "EVIDENCE_HASH_CHECK"
        and event["details"]["phase"] == "after_source_edit"
    ]
    assert result == {"result": "CHANGED", "checked": 2}
    assert {
        (event["details"]["check_location"], event["details"]["result"])
        for event in checks
    } == {("source", "CHANGED"), ("preserved", "UNCHANGED")}
    assert all(event["details"]["expected_sha256"] == item["sha256"] for event in checks)
    assert case.verify()


def test_live_acquisition_manifest_detects_added_changed_and_missing_files(tmp_path):
    from live_acquisition.manifest import (
        build_manifest,
        canonical_manifest_bytes,
    )

    case = CaseStore(tmp_path / "cases").create_case(
        "manifest-integrity", "examiner", "reference"
    )
    acquisition_id = "acq123"
    package_root = case.root / "intake" / "LIVE_acq123"
    package_root.mkdir(parents=True)
    evidence = package_root / "health.csv"
    evidence.write_text("timestamp,steps\n2026-01-01,10\n", encoding="utf-8")
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    manifest, manifest_digest = build_manifest(
        acquisition_id=acquisition_id,
        acquisition_method="live_adb",
        package_path="intake/LIVE_acq123",
        device={"model": "Test"},
        selected_options={"include_device_context": True},
        files=[
            {
                "path": "health.csv",
                "source_path": "/sdcard/Download/health.csv",
                "acquisition_method": "user_export",
                "bytes": evidence.stat().st_size,
                "sha256_host": digest,
                "sha256_intake": digest,
            }
        ],
    )
    acquisition_dir = case.root / "acquisitions" / acquisition_id
    acquisition_dir.mkdir(parents=True)
    manifest_path = acquisition_dir / "manifest.json"
    manifest_path.write_bytes(canonical_manifest_bytes(manifest))
    audit_path = acquisition_dir / "live_acquisition.jsonl"
    audit_path.write_text('{"action":"DEVICE_COMMAND"}\n', encoding="utf-8")
    audit_digest = hashlib.sha256(audit_path.read_bytes()).hexdigest()
    link = {
        "acquisition_id": acquisition_id,
        "manifest_path": "acquisitions/acq123/manifest.json",
        "manifest_sha256": manifest_digest,
        "audit_path": "acquisitions/acq123/live_acquisition.jsonl",
        "audit_log_sha256": audit_digest,
        "package_path": "intake/LIVE_acq123",
    }
    case.log("LIVE_ACQUISITION_AUDIT_LINK", **link)
    case.log("LIVE_ACQUISITION_MANIFEST", **link)

    service._verify_acquisition_manifests(case, "before_analysis")
    (package_root / "added.txt").write_text("added", encoding="utf-8")
    with pytest.raises(EvidenceIntegrityError, match="added=1"):
        service._verify_acquisition_manifests(case, "before_analysis")

    (package_root / "added.txt").unlink()
    evidence.write_text("timestamp,steps\n2026-01-01,99\n", encoding="utf-8")
    with pytest.raises(EvidenceIntegrityError, match="changed=2"):
        service._verify_acquisition_manifests(case, "before_analysis")

    evidence.unlink()
    with pytest.raises(EvidenceIntegrityError, match="missing=1"):
        service._verify_acquisition_manifests(case, "before_analysis")


def test_analysis_verifies_before_and_after_and_hashes_outputs(tmp_path):
    source = _csv(tmp_path / "heart_rate.csv")
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("analysis", "examiner", "reference")
    item = case.add_evidence(source)

    meta = service.run_analysis(case, [source], "Family", "cloud", "UTC")
    assert meta["custody_summary"]["integrity_status"] == "MATCH"
    assert "VERIFIED" not in meta["custody_summary"]["integrity_status"]
    assert meta["custody_summary"]["report_snapshot"]["summary_rows"][0][
        "Result"
    ] == "MATCH"
    assert meta["custody_summary"]["report_snapshot"]["file_rows"][0][
        "SHA-256 before analysis"
    ] == item["sha256"]
    assert meta["custody_summary"]["report_snapshot"]["file_rows"][0][
        "SHA-256 at report generation"
    ] == item["sha256"]

    events = _records(case)
    verified = [
        event["details"]["phase"]
        for event in events
        if event["action"] == "VERIFIED"
    ]
    assert verified == [
        "before_analysis",
        "after_analysis",
        "before_report_generation",
    ]
    action_events = {
        event["action"]: event for event in events
        if event["action"] in {"ANALYSIS_STARTED", "analysis_complete"}
    }
    assert action_events["ANALYSIS_STARTED"]["details"]["evidence_integrity"] == "UNCHANGED"
    assert action_events["analysis_complete"]["details"]["evidence_integrity"] == "UNCHANGED"
    for event in events:
        if event["action"] not in {"OUTPUT_HASH", "REPORT_GENERATED"}:
            continue
        details = event["details"]
        assert details["input_sha256"] == [item["sha256"]]
        assert details["parser_version"] == VERSION
        assert details["parameters"] == meta["analysis_parameters"]
        output = case.root / event["artifact_id"]
        assert hashlib.sha256(output.read_bytes()).hexdigest() == event["artifact_sha256"]
    assert any(event["action"] == "REPORT_GENERATED" for event in events)
    report_html = (case.root / "report.html").read_text(encoding="utf-8")
    assert "Chain of custody" in report_html
    assert "Analysis parameters" not in report_html
    assert "Method notes" not in report_html


def test_live_report_uses_manifest_and_package_hash_checkpoints(tmp_path):
    from live_acquisition.manifest import (
        build_manifest,
        canonical_manifest_bytes,
    )

    case = CaseStore(tmp_path / "cases").create_case(
        "live-report", "examiner", "reference"
    )
    acquisition_id = "report123"
    package_root = case.root / "intake" / f"LIVE_{acquisition_id}"
    package_root.mkdir(parents=True)
    evidence = _csv(package_root / "heart_rate.csv")
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    manifest, manifest_digest = build_manifest(
        acquisition_id=acquisition_id,
        acquisition_method="live_adb",
        package_path=f"intake/LIVE_{acquisition_id}",
        device={
            "device_id": "device-1",
            "manufacturer": "Test",
            "model": "Watch",
            "os_version": "Android 16",
            "rooted": False,
        },
        selected_options={
            "include_device_context": False,
            "include_vendor_exports": False,
        },
        files=[
            {
                "path": evidence.name,
                "source_path": "/sdcard/Android/data/com.test/heart_rate.csv",
                "acquisition_method": "adb_pull",
                "bytes": evidence.stat().st_size,
                "sha256_host": digest,
                "sha256_intake": digest,
            }
        ],
    )
    acquisition_dir = case.root / "acquisitions" / acquisition_id
    acquisition_dir.mkdir(parents=True)
    manifest_path = acquisition_dir / "manifest.json"
    manifest_path.write_bytes(canonical_manifest_bytes(manifest))
    audit_path = acquisition_dir / "live_acquisition.jsonl"
    audit_path.write_text('{"action":"DEVICE_COMMAND"}\n', encoding="utf-8")
    audit_digest = hashlib.sha256(audit_path.read_bytes()).hexdigest()
    links = {
        "acquisition_id": acquisition_id,
        "manifest_path": manifest_path.relative_to(case.root).as_posix(),
        "manifest_sha256": manifest_digest,
        "audit_path": audit_path.relative_to(case.root).as_posix(),
        "audit_log_sha256": audit_digest,
    }
    case.log("LIVE_ACQUISITION_AUDIT_LINK", **links)
    case.add_evidence(evidence, acquisition_method="adb_pull")

    meta = service.run_analysis(case, [evidence], "Family", "live", "UTC")

    snapshot = meta["custody_summary"]["report_snapshot"]
    assert snapshot["custody_chain_result"] == "MATCH"
    assert snapshot["summary_rows"][0]["Acquisition method"] == "live_adb"
    assert snapshot["summary_rows"][0]["Result"] == "MATCH"
    assert snapshot["summary_rows"][0][
        "Package inventory SHA-256 at intake"
    ] == snapshot["summary_rows"][0][
        "Package inventory SHA-256 at report generation"
    ]
    assert snapshot["file_rows"][0]["SHA-256 at intake"] == digest
    assert snapshot["file_rows"][0]["SHA-256 before analysis"] == digest
    assert snapshot["file_rows"][0]["SHA-256 at report generation"] == digest
    package_phases = [
        event["details"]["phase"]
        for event in _records(case)
        if event["action"] == "ACQUISITION_PACKAGE_HASH_CHECK"
    ]
    assert package_phases == ["before_analysis", "before_report"]
    loaded = service.load_analysis(case.id, case.root.parent, "UTC")
    titles = [section["title"] for section in loaded["sections"]]
    assert titles[:4] == [
        "Chain of custody",
        "Device summary",
        "Human-related data coverage",
        "Evidence overview",
    ]
    coverage = next(
        section
        for section in loaded["sections"]
        if section["title"] == "Human-related data coverage"
    )["tables"][0][1].set_index("Category")
    assert coverage.loc["Heart rate", "Status"] == "PARSED"
    assert coverage.loc["Heart rate", "Record count"] == 1


def test_modified_stored_evidence_is_refused_and_reported_in_ui(
    qtbot, tmp_path, monkeypatch
):
    source = _csv(tmp_path / "heart_rate.csv")
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("tampered-evidence", "examiner", "reference")
    item = case.add_evidence(source)
    stored = Path(item["stored_path"])
    os.chmod(stored, stat.S_IREAD | stat.S_IWRITE)
    content = bytearray(stored.read_bytes())
    content[-2] ^= 1
    stored.write_bytes(content)

    with pytest.raises(EvidenceIntegrityError, match="verification failed") as error:
        service.run_analysis(case, [source], "Family", "cloud", "UTC")

    events = _records(case)
    assert events[-1]["action"] == "MISMATCH"
    assert events[-1]["details"]["phase"] == "before_analysis"
    assert not (case.root / "samples.csv.gz").exists()

    page = AnalysisPage(store)
    qtbot.addWidget(page)
    page._current_case_id = case.id
    monkeypatch.setattr(QMessageBox, "critical", lambda *_args: None)
    page._on_analysis_failed(str(error.value))
    assert "FAILED" in page.integrity_label.text()
    assert "refused" in page.integrity_label.text().lower()


@pytest.mark.parametrize(
    ("tamper", "first_broken", "reason"),
    [
        ("edit", 2, "Entry hash"),
        ("delete_tail", 4, "checkpoint"),
        ("reorder", 1, "Sequence"),
    ],
)
def test_chain_identifies_first_broken_entry(tmp_path, tamper, first_broken, reason):
    store = CaseStore(tmp_path / "cases")
    case = store.create_case(f"tamper-{tamper}", "examiner", "reference")
    for index in range(3):
        case.log("TEST_EVENT", index=index)
    ledger = case.root / "custody.jsonl"
    original = ledger.read_text(encoding="utf-8").splitlines()

    if tamper == "edit":
        entry = json.loads(original[1])
        entry["details"]["index"] = 99
        original[1] = json.dumps(entry)
    elif tamper == "delete_tail":
        original.pop()
    else:
        original[0], original[1] = original[1], original[0]
    ledger.write_text("\n".join(original) + "\n", encoding="utf-8")

    result = store.verify_chain(case.id)
    assert not result.valid
    assert result.first_broken_sequence == first_broken
    assert reason.lower() in result.reason.lower()


def test_anchor_records_head_and_detects_later_ledger_tampering(tmp_path):
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("anchored", "examiner", "reference")
    case.log("TEST_EVENT", value="before-anchor")

    anchor_entry = store.anchor(case.id)

    assert anchor_entry["action"] == "ANCHOR"
    assert anchor_entry["details"]["head_hash"] == anchor_entry["previous_entry_hash"]
    assert anchor_entry["details"]["backend"] == "local-demo"
    assert store.verify_anchor(case.id)

    ledger = case.root / "custody.jsonl"
    entries = ledger.read_text(encoding="utf-8").splitlines()
    changed = json.loads(entries[0])
    changed["details"]["examiner"] = "tampered"
    entries[0] = json.dumps(changed)
    ledger.write_text("\n".join(entries) + "\n", encoding="utf-8")

    assert not store.verify_anchor(case.id)
