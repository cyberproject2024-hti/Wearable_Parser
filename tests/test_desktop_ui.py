from __future__ import annotations

import json
import logging
from pathlib import Path
import zipfile

import pandas as pd
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QMessageBox, QPushButton

from desktop.app_paths import AppPaths
from desktop.main_window import MainWindow
from desktop.pages.analysis_page import AddEvidenceDialog, AnalysisPage
from desktop.pages.case_management import NewCaseDialog
from desktop.pages.settings_page import SettingsPage
from smartwatch_fw import service
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.settings import AppSettings


def _settings(tmp_path, **overrides):
    values = {
        "data_dir": str(tmp_path / "data"),
        "default_export_dir": str(tmp_path / "exports"),
        "log_dir": str(tmp_path / "logs"),
        "temp_dir": str(tmp_path / "temp"),
    }
    values.update(overrides)
    return AppSettings(**values)


def _paths(tmp_path, settings):
    data = tmp_path / "data"
    return AppPaths(
        user_data=data,
        cases=data / "cases",
        logs=tmp_path / "logs",
        temporary=tmp_path / "temp",
        exports=Path(settings.default_export_dir),
        settings_file=tmp_path / "settings.json",
    )


def _create_sample_csv(path: Path) -> Path:
    df = pd.DataFrame(
        {
            "timestamp": [
                "2026-01-01 10:00:00",
                "2026-01-01 10:01:00",
                "2026-01-01 10:02:00",
            ],
            "heart_rate": [70, 72, 74],
            "steps": [100, 200, 150],
        }
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


def test_main_window_navigates_and_opens_selected_case(qtbot, tmp_path):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    case = CaseStore(paths.cases).create_case("desktop-case", "examiner", "reference")
    case.log("intake", family="Fitbit", interface="cloud", note="intake note")
    window = MainWindow(settings, paths)
    qtbot.addWidget(window)

    assert not window.windowIcon().isNull()
    assert window.pages.currentIndex() == 0
    window.navigation.setCurrentRow(2)
    assert window.pages.currentIndex() == 2
    window.navigation.setCurrentRow(0)
    window.home_page.refresh()
    window.home_page.case_table.selectRow(0)
    window.home_page.open_selected_case()

    assert window.pages.currentIndex() == 1
    assert window.case_page.selected_case_id() == "desktop-case"
    assert "intake note" in window.case_page.selected_case_label.text()


def test_analysis_tab_hides_demo_and_uses_non_primary_run_button(qtbot, tmp_path):
    settings = _settings(tmp_path)
    window = MainWindow(settings, _paths(tmp_path, settings))
    qtbot.addWidget(window)
    analysis_page = AnalysisPage(window.case_store)
    qtbot.addWidget(analysis_page)

    for page, run_button in (
        (window.case_page, window.case_page.run_analysis_button),
        (analysis_page, analysis_page.run_analysis_btn),
    ):
        demo_labels = [
            button.text()
            for button in page.findChildren(QPushButton)
            if "Fitbit Demo" in button.text()
        ]
        assert not demo_labels
        assert not run_button.property("primary")


def test_new_case_dialog_uses_context_and_nested_acquisition_types(qtbot):
    dialog = NewCaseDialog()
    qtbot.addWidget(dialog)

    assert dialog.interface.itemText(0) == "Extracted Data"
    assert not hasattr(dialog, "guidance")
    assert not hasattr(dialog, "provenance")
    dialog.interface.setCurrentIndex(dialog.interface.findData("cloud"))
    dialog.acquisition_detail.setCurrentText("App backup + decompiled app")
    dialog.context.setPlainText("Case context")

    values = dialog.values()

    assert values["acquisition_detail"] == "App backup + decompiled app"
    assert values["context"] == "Case context"


def test_home_delete_key_confirms_and_deletes_selected_case(qtbot, tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    case = CaseStore(paths.cases).create_case("delete-from-home", "examiner", "reference")
    (case.root / "evidence.bin").write_bytes(b"evidence")
    window = MainWindow(settings, paths)
    qtbot.addWidget(window)
    window.home_page.case_table.selectRow(0)
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes,
    )

    qtbot.keyClick(window.home_page.case_table, Qt.Key.Key_Delete)

    assert not case.root.exists()
    assert window.home_page.case_table.rowCount() == 0
    assert not hasattr(window.home_page, "refresh_button")


def test_main_window_creates_case_with_intake_custody(qtbot, tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    window = MainWindow(settings, paths)
    qtbot.addWidget(window)

    class AcceptedDialog:
        DialogCode = QDialog.DialogCode

        def __init__(self, _examiner, _parent):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

        @staticmethod
        def values():
            return {
                "case_id": "created-case",
                "examiner": "Examiner",
                "authority": "Reference",
                "family": "Fitbit",
                "interface": "cloud",
                "acquisition_detail": "App backup",
                "context": "source context",
            }

    monkeypatch.setattr("desktop.main_window.NewCaseDialog", AcceptedDialog)
    window.create_case()

    assert window.case_page.selected_case_id() == "created-case"
    assert window.case_store.verify("created-case")
    details = window.case_store.case_info("created-case")
    assert details["family"] == "Fitbit"
    assert details["acquisition_detail"] == "App backup"
    assert details["context"] == "source context"


def test_settings_page_persists_and_emits_updated_settings(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    page = SettingsPage(settings, paths)
    qtbot.addWidget(page)
    monkeypatch.setattr(QMessageBox, "information", lambda *_args, **_kwargs: None)
    emitted = []
    page.settings_saved.connect(emitted.append)
    page.examiner_name.setText("Default examiner")
    page.appearance.setCurrentText("Dark")

    page.save_settings()

    saved = AppSettings.load(paths.settings_file)
    assert saved.examiner_name == "Default examiner"
    assert saved.appearance == "dark"
    assert emitted == [saved]
    assert json.loads(paths.settings_file.read_text(encoding="utf-8"))["timezone"] == "Asia/Kolkata"


def test_settings_page_copies_existing_cases_when_data_folder_changes(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    case = CaseStore(paths.cases).create_case("case-to-copy", "examiner", "reference")
    evidence = case.root / "intake" / "evidence.csv"
    evidence.write_text("timestamp,value\n2025-01-01T00:00:00Z,1\n", encoding="utf-8")

    page = SettingsPage(settings, paths)
    qtbot.addWidget(page)
    page.data_dir.setText(str(tmp_path / "new-data"))
    monkeypatch.setattr(QMessageBox, "information", lambda *_args, **_kwargs: None)

    page.save_settings()

    copied_evidence = (
        tmp_path / "new-data" / "cases" / case.id / "intake" / evidence.name
    )
    assert copied_evidence.read_text(encoding="utf-8") == evidence.read_text(
        encoding="utf-8"
    )
    assert evidence.exists()
    assert AppSettings.load(paths.settings_file).data_dir == str(tmp_path / "new-data")


def test_settings_page_refuses_to_overwrite_cases_in_new_data_folder(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    CaseStore(paths.cases).create_case("source-case", "examiner", "reference")
    destination_case = (
        tmp_path / "new-data" / "cases" / "existing-case" / "case.json"
    )
    destination_case.parent.mkdir(parents=True)
    destination_case.write_text("existing", encoding="utf-8")

    page = SettingsPage(settings, paths)
    qtbot.addWidget(page)
    page.data_dir.setText(str(tmp_path / "new-data"))
    errors = []
    monkeypatch.setattr(
        QMessageBox, "critical", lambda _self, title, message: errors.append(message)
    )

    page.save_settings()

    assert errors
    assert "already contains cases" in errors[0]
    assert not paths.settings_file.exists()
    assert destination_case.read_text(encoding="utf-8") == "existing"


def test_settings_page_applies_paths_logging_timezone_and_exit_cleanup(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    window = MainWindow(settings, paths)
    qtbot.addWidget(window)
    page = window.settings_page

    page.data_dir.setText(str(tmp_path / "new-data"))
    page.export_dir.setText(str(tmp_path / "new-exports"))
    page.timezone.setCurrentText("UTC")
    page.appearance.setCurrentText("Dark")
    assert "#202832" in QApplication.instance().styleSheet()
    page.log_level.setCurrentText("DEBUG")
    page.log_dir.setText(str(tmp_path / "new-logs"))
    page.log_retention.setValue(7)
    page.temp_dir.setText(str(tmp_path / "new-temp"))
    page.clear_temp_on_exit.setChecked(False)
    page.examiner_name.setText("Default examiner")
    monkeypatch.setattr(QMessageBox, "information", lambda *_args, **_kwargs: None)

    page.save_settings()

    assert window.paths.user_data == tmp_path / "new-data"
    assert window.paths.exports == tmp_path / "new-exports"
    assert window.paths.logs == tmp_path / "new-logs"
    assert window.paths.temporary == tmp_path / "new-temp"
    assert window.case_page.timezone == "UTC"
    assert window.settings.appearance == "dark"
    assert "JSON" not in page.settings_note.text()
    assert window.settings.examiner_name == "Default examiner"
    assert window.settings.clear_temp_on_exit is False
    assert window.logger.level == logging.DEBUG
    assert window.logger.handlers[0].backupCount == 7
    assert (tmp_path / "new-exports").is_dir()

    temporary_file = window.paths.temporary / "leave-on-exit.tmp"
    temporary_file.write_text("keep", encoding="utf-8")
    window.close()
    assert temporary_file.exists()


def test_clear_temporary_files_now_deletes_only_after_confirmation(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.temporary.mkdir(parents=True)
    temporary_file = paths.temporary / "scratch.tmp"
    temporary_file.write_text("temporary", encoding="utf-8")
    page = SettingsPage(settings, paths)
    qtbot.addWidget(page)
    monkeypatch.setattr(
        QMessageBox, "question", lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes
    )
    monkeypatch.setattr(QMessageBox, "information", lambda *_args, **_kwargs: None)

    page.clear_temporary_files()

    assert not temporary_file.exists()


def test_desktop_ui_evidence_ingestion_and_background_analysis_trigger(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    case_store = CaseStore(paths.cases)
    case = case_store.create_case("case-intake-analysis", "examiner", "reference")

    window = MainWindow(settings, paths)
    qtbot.addWidget(window)

    window.open_case(case.id)
    assert window.case_page.selected_case_id() == case.id

    # 1. Evidence Ingestion
    sample_file = _create_sample_csv(tmp_path / "raw" / "device_data.csv")

    class MockEvidenceDialog:
        DialogCode = QDialog.DialogCode

        def __init__(self, *args, **kwargs):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

        def values(self):
            return {
                "files": [sample_file],
                "family": "Fitbit / Google Pixel Watch",
                "interface": "device",
                "timezone": "UTC",
                "provenance_note": "USB extract",
            }

    monkeypatch.setattr("desktop.pages.case_management.AddEvidenceDialog", MockEvidenceDialog)
    monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: None)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: None)
    monkeypatch.setattr(QMessageBox, "critical", lambda *args, **kwargs: None)

    window.case_page.add_evidence_to_selected_case()
    assert window.case_page.evidence_table.rowCount() == 1
    assert window.case_page.evidence_table.item(0, 0).text() == "device_data.csv"

    # 2. Trigger Background Forensic Analysis
    window.case_page.run_analysis_on_selected_case()
    assert window.case_page.tabs.currentIndex() == 1  # Switched to Analyze Evidence tab
    assert window.case_page.active_worker is not None

    with qtbot.waitSignal(window.case_page.active_worker.finished, timeout=15000):
        pass

    assert window.case_page.progress_bar.value() == 100
    assert "Forensic analysis completed" in window.case_page.status_label.text()
    assert "6" in window.case_page.results_viewer.total_samples_card.text()
    assert "HUMAN METRICS AVAILABLE" in window.case_page.results_viewer.verdict_status.text()


def test_desktop_ui_report_generation_and_export(qtbot, tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    case_store = CaseStore(paths.cases)
    case = case_store.create_case("case-report-gen", "examiner", "reference")
    csv_file = _create_sample_csv(case.root / "intake" / "data.csv")
    case.add_evidence(csv_file, "device")
    service.run_analysis(case, [csv_file], "Fitbit / Google Pixel Watch", "device", "UTC")

    window = MainWindow(settings, paths)
    qtbot.addWidget(window)
    window.open_case(case.id)
    assert window.case_page.tabs.currentIndex() == 1  # Analyze Evidence tab

    opened_urls = []
    monkeypatch.setattr(
        "desktop.pages.case_management.QDesktopServices.openUrl",
        lambda url: opened_urls.append(url.toString()),
    )
    monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: None)

    # 1. Open HTML Report
    window.case_page.open_html_report(case.id)
    assert any("report.html" in u for u in opened_urls)

    # 2. Open PDF Report (generated via smartwatch_fw.service.build_pdf_for_analysis)
    window.case_page.open_pdf_report(case.id)
    assert any("report.pdf" in u for u in opened_urls)
    assert (case.root / "report.pdf").exists()

    # 3. Export PDF Report
    target_pdf = tmp_path / "custom_report.pdf"
    pdf_initial_paths = []
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (
            pdf_initial_paths.append(args[2]) or (str(target_pdf), "PDF")
        ),
    )
    window.case_page.export_pdf_report(case.id)
    assert target_pdf.exists()
    assert pdf_initial_paths[-1] == str(paths.exports / f"{case.id}_report.pdf")

    # 4. Export Verified Bundle
    target_zip = tmp_path / "verified.zip"
    staged_bundles = []
    original_bundle_to_path = window.case_store.bundle_to_path

    def record_staged_bundle(case_id, destination):
        staged_bundles.append(Path(destination))
        return original_bundle_to_path(case_id, destination)

    monkeypatch.setattr(window.case_store, "bundle_to_path", record_staged_bundle)
    monkeypatch.setattr(
        QFileDialog,
        "getSaveFileName",
        lambda *args, **kwargs: (
            pdf_initial_paths.append(args[2]) or (str(target_zip), "ZIP")
        ),
    )
    window.case_page.export_verified_case_bundle(case.id)
    assert target_zip.exists()
    assert pdf_initial_paths[-1] == str(paths.exports / f"{case.id}.zip")
    assert staged_bundles[0].parent == paths.temporary
    assert not staged_bundles[0].exists()
    with zipfile.ZipFile(target_zip) as z:
        assert "case.json" in z.namelist()
        assert "custody.jsonl" in z.namelist()


# ---------------------------------------------------------------------------
# Phase 3 additions: demo run, custody verification, guards, packaging helpers
# ---------------------------------------------------------------------------


def _create_demo_dir(path: Path) -> Path:
    """Small Fitbit-style multi-participant export (minuteStepsNarrow format)."""
    path.mkdir(parents=True, exist_ok=True)
    rows = []
    start = pd.Timestamp("2016-04-12 08:00:00")
    for participant, minutes in (("1111111111", 240), ("2222222222", 60)):
        for minute in range(minutes):
            stamp = start + pd.Timedelta(minutes=minute)
            rows.append(
                {
                    "Id": participant,
                    "ActivityMinute": stamp.strftime("%m/%d/%Y %I:%M:%S %p").lstrip("0"),
                    "Steps": (minute * 7) % 90,
                }
            )
    pd.DataFrame(rows).to_csv(path / "minuteStepsNarrow_merged.csv", index=False)
    return path


class _RecordingMessageBox:
    """Stand-in for QMessageBox(icon, title, text, parent=...).exec()."""

    Icon = QMessageBox.Icon
    StandardButton = QMessageBox.StandardButton
    shown: list[tuple] = []

    def __init__(self, icon, title, text, parent=None):
        self.args = (icon, title, text)

    def exec(self):
        _RecordingMessageBox.shown.append(self.args)
        return 0

    information = staticmethod(lambda *a, **k: None)
    warning = staticmethod(lambda *a, **k: QMessageBox.StandardButton.No)
    critical = staticmethod(lambda *a, **k: None)


def test_desktop_ui_fitbit_demo_runs_in_background_and_selects_case(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    demo_dir = _create_demo_dir(tmp_path / "demo_data")
    monkeypatch.setattr("desktop.pages.case_management.find_demo_dir", lambda: demo_dir)
    monkeypatch.setattr(QMessageBox, "critical", lambda *a, **k: None)

    window = MainWindow(settings, paths)
    qtbot.addWidget(window)
    page = window.case_page

    page.run_fitbit_demo()
    assert page.tabs.currentIndex() == 1
    assert not page.run_analysis_button.isEnabled()  # UI locked while running
    assert page.cancel_button.isEnabled()

    with qtbot.waitSignal(page.active_worker.finished, timeout=30000):
        pass

    assert page.progress_bar.value() == 100
    assert "demo analysis completed" in page.status_label.text().lower()
    assert page.run_analysis_button.isEnabled()
    demo_case = page.selected_case_id()
    assert demo_case
    info = window.case_store.case_info(demo_case)
    assert info["examiner"] == "demo"
    # Only the dominant participant's derived file is registered as evidence
    assert any(e["name"] == "minuteStepsNarrow_merged.csv" for e in info["evidence"])
    assert window.case_store.verify(demo_case)


def test_desktop_ui_run_analysis_without_evidence_warns(qtbot, tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    CaseStore(paths.cases).create_case("empty-case", "examiner", "reference")
    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: warnings.append(a[1]))

    window = MainWindow(settings, paths)
    qtbot.addWidget(window)
    window.open_case("empty-case")
    window.case_page.run_analysis_on_selected_case()

    assert warnings == ["No Evidence"]
    assert window.case_page.active_worker is None


def test_desktop_ui_verifies_custody_chain_and_detects_tampering(
    qtbot, tmp_path, monkeypatch
):
    settings = _settings(tmp_path)
    paths = _paths(tmp_path, settings)
    paths.ensure_directories()
    case = CaseStore(paths.cases).create_case("custody-case", "examiner", "reference")
    evidence = _create_sample_csv(case.root / "intake" / "data.csv")
    case.add_evidence(evidence, "device")
    service.run_analysis(case, [evidence], "Fitbit / Google Pixel Watch", "device", "UTC")

    _RecordingMessageBox.shown = []
    monkeypatch.setattr("desktop.pages.case_management.QMessageBox", _RecordingMessageBox)
    window = MainWindow(settings, paths)
    qtbot.addWidget(window)
    window.open_case(case.id)

    window.case_page.verify_selected_case()
    assert _RecordingMessageBox.shown[-1][2] == "Custody chain is valid."

    # Tamper with a custody event: the hash chain must no longer verify
    custody = case.root / "custody.jsonl"
    lines = custody.read_text(encoding="utf-8").splitlines()
    event = json.loads(lines[0])
    event["examiner"] = "someone-else"
    lines[0] = json.dumps(event)
    custody.write_text("\n".join(lines) + "\n", encoding="utf-8")

    window.case_page.verify_selected_case()
    assert "Custody chain verification failed at entry 1" in _RecordingMessageBox.shown[-1][2]
    assert _RecordingMessageBox.shown[-1][0] == QMessageBox.Icon.Warning


def test_find_demo_dir_prefers_bundled_data_when_frozen(tmp_path, monkeypatch):
    import sys

    from desktop.pages.analysis_page import find_demo_dir

    bundle = tmp_path / "_internal"
    (bundle / "demo_data").mkdir(parents=True)
    (bundle / "demo_data" / "heart_rate.csv").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "WearableParser.exe"))

    assert find_demo_dir() == bundle / "demo_data"


def test_demo_subset_selects_same_participant_as_full_demo(tmp_path):
    import importlib.util

    from smartwatch_fw.demo_tools import prepare_fitbit_demo

    script = Path(__file__).resolve().parents[1] / "scripts" / "build_demo_subset.py"
    spec = importlib.util.spec_from_file_location("build_demo_subset", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    full = _create_demo_dir(tmp_path / "full")
    (full / "heart_rate.csv").write_text("start_time,value_1\n", encoding="utf-8")
    subset = module.build_demo_subset(full, tmp_path / "subset")

    full_id, full_files, _, _ = prepare_fitbit_demo(full, tmp_path / "out_full")
    sub_id, sub_files, _, _ = prepare_fitbit_demo(subset, tmp_path / "out_subset")
    assert full_id == sub_id == "1111111111"
    assert (subset / "heart_rate.csv").exists()
    assert full_files[0].read_bytes() == sub_files[0].read_bytes()
