from __future__ import annotations

import json
from pathlib import Path
import time
import zipfile

import pandas as pd
import pytest
from PySide6.QtCore import QThread, Qt
from PySide6.QtWidgets import QDialog, QFileDialog, QMessageBox

from desktop.app_paths import AppPaths
from desktop.pages.analysis_page import (
    AddEvidenceDialog,
    AnalysisPage,
    ResultsViewerWidget,
)
from desktop.pages.case_management import CaseManagementPage
from desktop.workers import AnalysisWorker
from smartwatch_fw import Case, service
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.settings import AppSettings


def _create_sample_csv(path: Path) -> Path:
    df = pd.DataFrame(
        {
            "timestamp": [
                "2026-01-01 10:00:00",
                "2026-01-01 10:01:00",
                "2026-01-01 10:02:00",
            ],
            "heart_rate": [72, 75, 71],
            "steps": [10, 20, 15],
        }
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


def test_analysis_worker_executes_and_emits_progress_and_finished(qtbot, tmp_path):
    cases_dir = tmp_path / "cases"
    store = CaseStore(cases_dir)
    case = store.create_case("test-worker-case", "examiner", "reference")
    csv_file = _create_sample_csv(case.root / "intake" / "heart_rate.csv")
    case.add_evidence(csv_file, "device")

    worker = AnalysisWorker(
        case=case,
        files=[csv_file],
        family="Fitbit / Google Pixel Watch",
        interface="device",
        timezone="UTC",
        cases_dir=cases_dir,
    )

    progress_events = []
    worker.progress.connect(lambda stage, msg, pct: progress_events.append((stage, msg, pct)))

    with qtbot.waitSignal(worker.finished, timeout=10000) as blocker:
        worker.start()

    analysis = blocker.args[0]
    assert "meta" in analysis
    assert analysis["meta"]["case_id"] == "test-worker-case"
    assert len(analysis["samples"]) == 6  # 3 hr + 3 steps
    assert len(progress_events) >= 2
    # Check that progress stages were reported
    stages = [stage for stage, _, _ in progress_events]
    assert "initialization" in stages
    assert "reporting" in stages or "complete" in stages


def test_analysis_worker_cancellation(qtbot, tmp_path):
    cases_dir = tmp_path / "cases"
    store = CaseStore(cases_dir)
    case = store.create_case("test-cancel-case", "examiner", "reference")
    csv_file = _create_sample_csv(case.root / "intake" / "data.csv")

    worker = AnalysisWorker(
        case=case,
        files=[csv_file],
        family="Fitbit / Google Pixel Watch",
        interface="device",
        timezone="UTC",
        cases_dir=cases_dir,
    )

    # Cancel immediately before or right as it starts
    worker.cancel()
    assert worker.should_cancel()

    with qtbot.waitSignal(worker.cancelled, timeout=10000):
        worker.start()


def test_case_management_analysis_includes_nested_live_evidence(
    qtbot, tmp_path, monkeypatch
):
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("nested-live-evidence", "examiner", "reference")
    evidence = _create_sample_csv(
        case.root / "intake" / "LIVE_acquisition" / "heart_rate.csv"
    )
    case.add_evidence(evidence, surface="live")
    page = CaseManagementPage(store, timezone="UTC")
    qtbot.addWidget(page)
    page.refresh()
    page.case_table.selectRow(0)
    monkeypatch.setattr(QMessageBox, "warning", lambda *_args, **_kwargs: None)

    page.run_analysis_on_selected_case()
    worker = page.active_worker
    assert worker is not None
    with qtbot.waitSignal(worker.finished, timeout=15000) as blocker:
        pass

    assert [item["name"] for item in blocker.args[0]["meta"]["input_evidence"]] == [
        "heart_rate.csv"
    ]
    assert len(blocker.args[0]["samples"]) == 6


def test_add_evidence_dialog_keeps_case_metadata_read_only(qtbot, tmp_path):
    dialog = AddEvidenceDialog(
        default_timezone="Asia/Kolkata",
        case_metadata={
            "family": "Fitbit / Google Pixel Watch",
            "interface": "network",
            "acquisition_detail": "BLE logs (.pcap, .pcapng)",
            "context": "Test case context",
            "tz": "Asia/Kolkata",
            "live_acquisition_profile": "non_rooted_android",
        },
    )
    qtbot.addWidget(dialog)

    file1 = _create_sample_csv(tmp_path / "file1.csv")
    file2 = _create_sample_csv(tmp_path / "file2.csv")

    dialog._add_path(file1)
    dialog._add_path(file2)
    dialog._refresh_list()

    assert len(dialog.files()) == 2
    assert "2 file(s) selected" in dialog.summary_label.text()

    assert dialog.acquisition_detail.currentText() == "BLE logs (.pcap, .pcapng)"
    assert dialog.live_connect_group.title() == "Device Connected"
    assert dialog.live_profile.currentText() == "Non-rooted Android"
    assert not dialog.live_profile.isEnabled()
    assert not dialog.family.isEnabled()
    assert not dialog.interface.isEnabled()
    assert not dialog.acquisition_detail.isEnabled()
    assert not dialog.timezone.isEnabled()
    assert dialog.context.isReadOnly()
    values = dialog.values()
    assert values["files"] == [file1, file2]
    assert values["family"] == "Fitbit / Google Pixel Watch"
    assert values["acquisition_detail"] == "BLE logs (.pcap, .pcapng)"
    assert values["context"] == "Test case context"
    assert values["timezone"] == "Asia/Kolkata"
    assert values["live_data_acquisition"] is False


def test_add_evidence_dialog_prefills_case_intake_metadata(qtbot):
    dialog = AddEvidenceDialog(
        default_timezone="UTC",
        case_metadata={
            "family": "Fitbit / Google Pixel Watch",
            "interface": "network",
            "acquisition_detail": "BLE logs (.pcap, .pcapng)",
            "context": "Case intake context",
            "tz": "Asia/Kolkata",
        },
    )
    qtbot.addWidget(dialog)

    values = dialog.values()
    assert values["family"] == "Fitbit / Google Pixel Watch"
    assert values["interface"] == "network"
    assert values["acquisition_detail"] == "BLE logs (.pcap, .pcapng)"
    assert values["context"] == "Case intake context"
    assert values["timezone"] == "Asia/Kolkata"
    assert not dialog.family.isEnabled()
    assert not dialog.interface.isEnabled()
    assert dialog.context.isReadOnly()
    assert dialog.live_profile.currentText() == "None"
    assert values["live_data_acquisition"] is False


def test_case_management_add_evidence_and_analysis_flow(qtbot, tmp_path, monkeypatch):
    cases_dir = tmp_path / "cases"
    store = CaseStore(cases_dir)
    case = store.create_case("case-analysis-flow", "examiner", "reference")
    case.log(
        "intake",
        family="Garmin",
        interface="network",
        acquisition_detail="Device traffic",
        context="Initial case context",
        timezone="Asia/Kolkata",
    )

    page = CaseManagementPage(store, timezone="UTC")
    qtbot.addWidget(page)

    page.refresh()
    page.case_table.selectRow(0)
    assert page.selected_case_id() == "case-analysis-flow"

    # 1. Add Evidence
    evidence_file = _create_sample_csv(tmp_path / "source" / "steps.csv")

    dialog_defaults = {}

    class MockEvidenceDialog:
        DialogCode = QDialog.DialogCode

        def __init__(self, *args, **kwargs):
            dialog_defaults.update(kwargs)

        def exec(self):
            return QDialog.DialogCode.Accepted

        def values(self):
            return {
                "files": [evidence_file],
                "family": "Fitbit / Google Pixel Watch",
                "interface": "network",
                "timezone": "UTC",
                "provenance_note": "added via test",
            }

    monkeypatch.setattr("desktop.pages.case_management.AddEvidenceDialog", MockEvidenceDialog)
    monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: None)
    monkeypatch.setattr(QMessageBox, "critical", lambda *args, **kwargs: None)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: None)

    page.add_evidence_to_selected_case()
    assert dialog_defaults["default_timezone"] == "Asia/Kolkata"
    assert dialog_defaults["case_metadata"]["family"] == "Garmin"
    assert dialog_defaults["case_metadata"]["acquisition_detail"] == "Device traffic"
    assert dialog_defaults["case_metadata"]["context"] == "Initial case context"
    assert page.evidence_table.rowCount() == 1
    assert page.evidence_table.item(0, 0).text() == "steps.csv"
    assert page.evidence_progress_bar.value() == 100
    assert page.triage_ready_label.text() == "Artifact Triage is ready now"
    assert not page.triage_ready_label.isHidden()
    assert page.results_viewer.scope_options_checkbox.isEnabled()
    page.results_viewer.scope_options_checkbox.setChecked(True)

    # 2. Run Forensic Analysis
    load_analysis_on_gui_thread = []
    original_load_analysis = service.load_analysis

    def track_load_analysis(*args, **kwargs):
        load_analysis_on_gui_thread.append(QThread.currentThread() == page.thread())
        return original_load_analysis(*args, **kwargs)

    monkeypatch.setattr(service, "load_analysis", track_load_analysis)
    page.run_analysis_on_selected_case()
    assert page.active_worker is not None

    with qtbot.waitSignal(page.active_worker.finished, timeout=15000):
        pass

    # Verify results viewer populated
    assert load_analysis_on_gui_thread == [False]
    assert page.progress_bar.value() == 100
    assert "Forensic analysis completed" in page.status_label.text()
    assert "6" in page.results_viewer.total_samples_card.text()
    assert page.tabs.isTabEnabled(2)
    assert page.results_viewer.scope_options_checkbox.isChecked()
    assert not page.results_viewer.scope_group.isHidden()
    assert page.results_viewer.scope_table.rowCount() == 6
    page.tabs.setCurrentIndex(2)
    assert page.tabs.currentIndex() == 2
    assert page.results_viewer.determinations_table.rowCount() == 1
    assert page.results_viewer.open_html_btn.isEnabled()
    assert page.results_viewer.open_pdf_btn.isEnabled()
    assert page.results_viewer.export_bundle_btn.isEnabled()


def test_results_viewer_widget_summary_and_conclusion_logic(qtbot, tmp_path, monkeypatch):
    viewer = ResultsViewerWidget()
    qtbot.addWidget(viewer)

    samples = pd.DataFrame(
        {
            "ts": pd.date_range("2026-01-01", periods=11, freq="min", tz="UTC"),
            "metric": ["heart_rate"] * 5 + ["steps"] * 5 + ["spo2"],
            "value": [70, 72, 74, 76, 78, 100, 150, 200, 250, 300, 98],
        }
    )
    findings = pd.DataFrame(
        {
            "category": ["device", "sleep"],
            "key": ["manufacturer", "sleep_score"],
            "value": ["Fitbit", "85"],
        }
    )
    outcome = {
        "overall": {
            "status": "HUMAN_METRICS_AVAILABLE",
            "headline": "Recovered HR and Steps",
            "detail": "Test detail overview",
        },
        "determinations": [
            {
                "artifact": "test.csv",
                "kind": "csv",
                "status": "DATA_EXTRACTED",
                "headline": "Extracted 10 samples",
                "confidence": 0.95,
                "why": ["Timestamp and heart-rate columns were mapped."],
                "cannot_conclude": ["No clinical conclusion is drawn."],
                "next_steps": ["Review the source export."],
            }
        ],
    }
    analysis = {
        "samples": samples,
        "findings": findings,
        "outcome": outcome,
    }

    viewer.set_analysis("case-123", analysis)

    assert "11" in viewer.total_samples_card.text()
    assert "5 samples" in viewer.heart_rate_card.text()
    assert "5 samples" in viewer.steps_card.text()
    assert "1 samples" in viewer.spo2_card.text()
    assert "1 records" in viewer.sleep_card.text()
    assert "1 findings" in viewer.device_state_card.text()
    assert "HUMAN METRICS AVAILABLE" in viewer.verdict_status.text()
    assert viewer.source_context_status.text() == "Context dependent"
    assert "color: #b00020" in viewer.source_context_status.styleSheet()
    assert viewer.determinations_table.rowCount() == 1
    assert viewer.determinations_table.item(0, 0).text() == "test.csv"
    assert viewer.determinations_table.horizontalHeaderItem(4).text() == "Conclusion logic"
    assert viewer.determinations_table.cellWidget(0, 4).text() == "Conclusion logic"
    shown = []
    monkeypatch.setattr(
        QMessageBox,
        "information",
        lambda _parent, _title, message: shown.append(message),
    )
    viewer.determinations_table.cellWidget(0, 4).click()
    assert "Timestamp and heart-rate columns were mapped." in shown[0]
    assert "No clinical conclusion is drawn." in shown[0]


def test_results_viewer_scopes_timestamps_for_user_supplied_participant(qtbot):
    viewer = ResultsViewerWidget()
    qtbot.addWidget(viewer)
    samples = pd.DataFrame(
        {
            "ts": pd.to_datetime(
                [
                    "2026-01-01T10:00:00Z",
                    "2026-01-01T10:01:00Z",
                    "2026-01-01T10:02:00Z",
                    "2026-01-02T10:00:00Z",
                ],
                utc=True,
            ),
            "metric": ["heart_rate"] * 4,
            "value": [70, 75, 71, 80],
            "device": ["watch"] * 4,
            "surface": ["cloud"] * 4,
            "artifact": ["heart_rate.csv"] * 4,
            "vendor": ["csv"] * 4,
            "confidence": [0.6] * 4,
            "participant_id": ["P-1", "P-1", "P-2", "P-1"],
        }
    )
    analysis = {
        "meta": {"files": ["heart_rate.csv"]},
        "samples": samples,
        "findings": pd.DataFrame(
            columns=[
                "category",
                "key",
                "value",
                "surface",
                "artifact",
                "vendor",
                "confidence",
            ]
        ),
        "outcome": {
            "overall": {"status": "HUMAN_METRICS_AVAILABLE"},
            "determinations": [],
        },
        "timezone": "UTC",
        "report_case": type(
            "ReportCase", (), {"id": "case-scope", "evidence": {}}
        )(),
    }

    viewer.set_analysis("case-scope", analysis)
    assert viewer.participant_input.isEnabled()
    assert not viewer.scope_options_checkbox.isChecked()
    assert viewer.scope_group.isHidden()
    assert viewer.scope_table.rowCount() == 4
    assert not hasattr(viewer, "participant_selector")
    assert viewer.scope_start_date_combo.currentText() == "2026-01-01"
    assert viewer.scope_end_date_combo.currentText() == "2026-01-02"
    assert viewer.scope_start_date_combo.count() == 2
    viewer.participant_input.setText("P-1")
    viewer._refresh_scope_dates()
    assert viewer.scope_start_time_combo.count() == 4
    assert viewer.scope_start_time_combo.itemText(3) == "Enter manually..."
    viewer.scope_start_date_combo.setCurrentText("2026-01-01")
    viewer.scope_end_date_combo.setCurrentText("2026-01-01")
    viewer.scope_start_time_combo.setCurrentIndex(3)
    assert not viewer.scope_start_manual_input.isHidden()
    viewer.scope_start_manual_input.setText("10:01:00")
    viewer.scope_end_time_combo.setCurrentText("10:01:00")
    viewer.scope_options_checkbox.setChecked(True)
    assert not viewer.scope_group.isHidden()
    viewer.apply_scope_btn.click()

    assert viewer.scope_table.rowCount() == 1
    assert viewer.scope_table.item(0, 1).text() == "P-1"
    assert viewer.scope_table.item(0, 2).text() == "heart_rate"
    assert viewer.total_samples_card.text().endswith("1")
    assert (
        viewer.analysis_for_report("case-scope")["scope"]["participant_id"]
        == "P-1"
    )
    assert len(viewer.source_analysis_data["samples"]) == 4


def test_zip_timestamps_populate_choices_without_participant_ids(qtbot, tmp_path):
    store = CaseStore(tmp_path / "cases")
    case = store.create_case("case-numeric-participant", "examiner", "research")
    archive = tmp_path / "wearable-export.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(
            "export/heart_rate.csv",
            (
                "Id,timestamp,heart_rate\n"
                "31,2026-06-23T11:40:00Z,72\n"
                ",2026-06-23T11:41:00Z,75\n"
            ),
        )
    case.add_evidence(archive, "device")
    service.run_analysis(
        case, [archive], "Fitbit / Google Pixel Watch", "device", "UTC"
    )
    analysis = service.load_analysis(case.id, store.root, "UTC")

    assert analysis["samples"]["participant_id"].dropna().astype(str).tolist() == ["31"]
    analysis["samples"] = analysis["samples"].drop(columns=["participant_id"])
    viewer = ResultsViewerWidget()
    qtbot.addWidget(viewer)
    viewer.set_analysis(case.id, analysis)
    viewer.participant_input.setText("case-subject-31")

    assert viewer.scope_start_date_combo.currentText() == "2026-06-23"
    assert viewer.scope_end_date_combo.currentText() == "2026-06-23"
    assert viewer.scope_start_time_combo.itemText(0) == "11:40:00"
    assert viewer.scope_end_time_combo.itemText(0) == "11:40:00"
    viewer.scope_start_time_combo.setCurrentText("11:40:00")
    viewer.scope_end_time_combo.setCurrentText("11:41:00")
    viewer.scope_options_checkbox.setChecked(True)
    viewer.apply_scope_btn.click()
    assert viewer.scope_table.rowCount() == 2
    assert viewer.analysis_for_report(case.id)["scope"]["participant_id"] == "case-subject-31"


def test_case_management_opens_artefact_triage_after_filter(qtbot, tmp_path):
    cases_dir = tmp_path / "cases"
    store = CaseStore(cases_dir)
    case = store.create_case("case-triage-tab", "examiner", "research")
    csv_file = case.root / "intake" / "heart_rate.csv"
    csv_file.write_text(
        "Id,timestamp,heart_rate\n"
        "P-1,2026-01-01T10:00:00Z,70\n"
        "P-1,2026-01-02T10:01:00Z,75\n"
        "P-2,2026-01-01T10:00:00Z,110\n",
        encoding="utf-8",
    )
    case.add_evidence(csv_file, "device")
    service.run_analysis(
        case, [csv_file], "Fitbit / Google Pixel Watch", "device", "UTC"
    )

    page = CaseManagementPage(store, timezone="UTC")
    qtbot.addWidget(page)
    page.refresh()
    page.case_table.selectRow(0)

    assert page.tabs.count() == 3
    assert page.tabs.tabText(2) == "Artefact Triage"
    assert page.tabs.isTabEnabled(2)
    viewer = page.results_viewer
    viewer.scope_options_checkbox.setChecked(True)
    viewer.participant_input.setText("P-1")
    viewer._refresh_scope_dates()
    viewer.scope_start_time_combo.setCurrentText("10:00:00")
    viewer.scope_end_time_combo.setCurrentText("10:01:00")
    viewer.apply_scope_btn.click()

    assert page.tabs.currentIndex() == 2
    assert page.tabs.isTabEnabled(2)
    assert viewer.open_html_btn.isEnabled()
    assert viewer.open_pdf_btn.isEnabled()
    assert viewer.export_bundle_btn.isEnabled()
    scoped = viewer.analysis_for_report(case.id)
    assert len(scoped["samples"]) == 3
    assert scoped["scope"]["participant_id"] == "P-1"
    assert {
        viewer.scope_table.item(row, 1).text()
        for row in range(viewer.scope_table.rowCount())
    } == {"P-1", "P-2"}
    custody_events = store.custody(case.id)
    window_toggle = next(
        event for event in custody_events
        if event["action"] == "TRIAGE_WINDOW_TOGGLED"
    )
    applied_window = next(
        event for event in custody_events
        if event["action"] == "TRIAGE_WINDOW_APPLIED"
    )
    assert window_toggle["details"]["checked"] is True
    assert window_toggle["details"]["time_window_enabled"] is True
    assert applied_window["details"]["start_local"]
    assert applied_window["details"]["end_local"]
    assert applied_window["details"]["evidence_integrity"] == "UNCHANGED"


def test_case_management_report_actions(qtbot, tmp_path, monkeypatch):
    cases_dir = tmp_path / "cases"
    store = CaseStore(cases_dir)
    case = store.create_case("case-reports", "examiner", "reference")
    csv_file = _create_sample_csv(case.root / "intake" / "data.csv")
    case.add_evidence(csv_file, "device")
    service.run_analysis(case, [csv_file], "Fitbit / Google Pixel Watch", "device", "UTC")

    page = CaseManagementPage(store, timezone="UTC")
    qtbot.addWidget(page)
    page.refresh()
    page.case_table.selectRow(0)

    opened_urls = []
    monkeypatch.setattr(
        "desktop.pages.case_management.QDesktopServices.openUrl",
        lambda url: opened_urls.append(url.toString()) or True,
    )
    monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: None)
    monkeypatch.setattr(QMessageBox, "critical", lambda *args, **kwargs: None)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: None)

    # 1. Open HTML Report
    (case.root / "report.html").write_text("STALE REPORT", encoding="utf-8")
    page.open_html_report(case.id)
    assert len(opened_urls) == 1
    assert "report.html" in opened_urls[0]
    assert "STALE REPORT" not in (case.root / "report.html").read_text(
        encoding="utf-8"
    )
    assert "Visual analysis" in (case.root / "report.html").read_text(
        encoding="utf-8"
    )

    # 2. Open PDF Report
    (case.root / "report.pdf").write_bytes(b"STALE REPORT")
    page.open_pdf_report(case.id)
    assert len(opened_urls) == 2
    assert "report.pdf" in opened_urls[1]
    assert (case.root / "report.pdf").read_bytes().startswith(b"%PDF")

    # 3. Export PDF Report
    pdf_export_target = tmp_path / "exported_report.pdf"
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (str(pdf_export_target), "PDF"),
    )
    (case.root / "report.pdf").write_bytes(b"STALE REPORT")
    page.export_pdf_report(case.id)
    assert pdf_export_target.exists()
    assert pdf_export_target.read_bytes().startswith(b"%PDF")
    report_actions = [
        event for event in store.custody(case.id)
        if event["action"] in {"REPORT_OPEN", "REPORT_PDF_DOWNLOADED"}
    ]
    assert [
        (event["action"], event["details"].get("report_format"))
        for event in report_actions
        if event["action"] == "REPORT_OPEN"
    ] == [("REPORT_OPEN", "HTML"), ("REPORT_OPEN", "PDF")]
    assert any(
        event["action"] == "REPORT_PDF_DOWNLOADED"
        and event["details"]["result"] == "DOWNLOADED"
        for event in report_actions
    )

    # 4. Export Verified Case Bundle
    zip_export_target = tmp_path / "verified_bundle.zip"
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (str(zip_export_target), "ZIP"),
    )
    page.export_verified_case_bundle(case.id)
    assert zip_export_target.exists()
    with zipfile.ZipFile(zip_export_target) as bundle:
        assert "custody.jsonl" in bundle.namelist()

