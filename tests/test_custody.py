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
    assert stored.name == expected
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == expected
    assert not stored.stat().st_mode & stat.S_IWRITE
    assert ingest["artifact_sha256"] == expected
    assert ingest["details"]["name"] == source.name
    assert ingest["details"]["bytes"] == source.stat().st_size
    assert ingest["details"]["source_path"] == str(source.resolve())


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


def test_analysis_verifies_before_and_after_and_hashes_outputs(tmp_path):
    source = _csv(tmp_path / "heart_rate.csv")
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("analysis", "examiner", "reference")
    item = case.add_evidence(source)

    meta = service.run_analysis(case, [source], "Family", "cloud", "UTC")

    events = _records(case)
    verified = [
        event["details"]["phase"]
        for event in events
        if event["action"] == "VERIFIED"
    ]
    assert verified == ["before_analysis", "after_analysis"]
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
    assert "Chain of custody" not in report_html
    assert "Analysis parameters" not in report_html
    assert "Method notes" not in report_html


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
