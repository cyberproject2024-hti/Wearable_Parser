from __future__ import annotations

import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSignalBlocker, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from smartwatch_fw.custody import (
    atomic_copy_file,
    atomic_write_bytes,
    atomic_write_text,
    sha256_file,
)
from desktop.pages.analysis_page import (
    AddEvidenceDialog,
    ResultsViewerWidget,
    find_demo_dir,
)
from desktop.workers import AnalysisWorker, DemoAnalysisWorker
from smartwatch_fw import Case, service
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.catalog import ACQUISITION_SUBTYPES, FAMILIES, INTERFACES

log = logging.getLogger(__name__)


class NewCaseDialog(QDialog):
    def __init__(self, examiner_name: str = "", parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create Case")
        layout = QFormLayout(self)
        self.case_id = QLineEdit()
        self.case_id.setPlaceholderText("Leave blank to generate an SWF-… ID")
        self.examiner = QLineEdit(examiner_name)
        self.authority = QLineEdit()
        self.authority.setPlaceholderText("Requesting officer / reference")
        self.family = QComboBox()
        self.family.addItems(list(FAMILIES))
        self.interface = QComboBox()
        for key, details in INTERFACES.items():
            self.interface.addItem(details[0], key)
        self.acquisition_detail = QComboBox()
        self.context = QPlainTextEdit()
        self.context.setMaximumHeight(90)
        layout.addRow("Case ID (optional)", self.case_id)
        layout.addRow("Examiner", self.examiner)
        layout.addRow("Requesting officer / reference", self.authority)
        layout.addRow("Wearable family", self.family)
        layout.addRow("Acquisition interface", self.interface)
        layout.addRow("Acquisition type", self.acquisition_detail)
        layout.addRow("Context", self.context)
        self.interface.currentIndexChanged.connect(self.update_acquisition_details)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Cancel | QDialogButtonBox.StandardButton.Ok
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)
        self.update_acquisition_details()

    def update_acquisition_details(self) -> None:
        interface = self.interface.currentData()
        self.acquisition_detail.clear()
        self.acquisition_detail.addItems(ACQUISITION_SUBTYPES.get(interface, []))

    def values(self) -> dict[str, str]:
        return {
            "case_id": self.case_id.text().strip(),
            "examiner": self.examiner.text().strip(),
            "authority": self.authority.text().strip(),
            "family": self.family.currentText(),
            "interface": self.interface.currentData(),
            "acquisition_detail": self.acquisition_detail.currentText(),
            "context": self.context.toPlainText().strip(),
        }


class CaseManagementPage(QWidget):
    new_case_requested = Signal()
    case_opened = Signal(str)

    def __init__(
        self,
        case_store: CaseStore,
        parent=None,
        timezone: str = "UTC",
    ):
        # Support either CaseManagementPage(case_store, parent) or CaseManagementPage(case_store, timezone, parent)
        if isinstance(parent, str):
            timezone, parent = parent, None
        super().__init__(parent)
        self.case_store = case_store
        self.timezone = timezone
        self.default_export_dir = Path.home() / "Documents"
        self.temporary_dir = self.case_store.root.parent / "tmp"
        self.active_worker: AnalysisWorker | DemoAnalysisWorker | None = None
        self._scope_preference_case_id: str | None = None
        self._participant_scope_requested = False

        layout = QVBoxLayout(self)

        # Tab Widget for Case Management
        self.tabs = QTabWidget(self)

        # -------------------------------------------------------------
        # Tab 1: Cases & Evidence
        # -------------------------------------------------------------
        cases_tab = QWidget()
        cases_layout = QVBoxLayout(cases_tab)

        actions = QHBoxLayout()
        self.new_case_button = QPushButton("Create Case")
        self.new_case_button.setProperty("primary", True)
        self.open_case_button = QPushButton("Open Case")
        self.verify_button = QPushButton("Verify custody chain")
        self.anchor_button = QPushButton("Anchor ledger head (demo)")
        self.export_button = QPushButton("Export Case Bundle")
        self.refresh_button = QPushButton("Refresh")

        for button in (
            self.new_case_button,
            self.open_case_button,
            self.verify_button,
            self.anchor_button,
            self.export_button,
            self.refresh_button,
        ):
            actions.addWidget(button)
        cases_layout.addLayout(actions)

        # Case Table
        self.case_table = QTableWidget(0, 5)
        self.case_table.setHorizontalHeaderLabels(
            ["Case ID", "Family", "Interface", "Status", "Examiner"]
        )
        self.case_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.case_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.case_table.horizontalHeader().setStretchLastSection(True)
        cases_layout.addWidget(self.case_table)

        self.selected_case_label = QLabel("Select a case to view its record.")
        cases_layout.addWidget(self.selected_case_label)

        # Evidence Table
        cases_layout.addWidget(QLabel("Registered evidence"))
        self.evidence_table = QTableWidget(0, 4)
        self.evidence_table.setHorizontalHeaderLabels(
            ["Name", "Size (bytes)", "SHA-256", "Derived from"]
        )
        self.evidence_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        cases_layout.addWidget(self.evidence_table)

        cases_layout.addWidget(QLabel("Custody log"))
        cases_layout.addWidget(QLabel(
            "External anchoring can show the log existed unchanged at that time; "
            "it does not prove evidence was authentic when acquired. The local demo "
            "anchor is not an external timestamp proof."
        ))
        self.custody_table = QTableWidget(0, 7)
        self.custody_table.setHorizontalHeaderLabels(
            [
                "Sequence",
                "UTC timestamp",
                "Action",
                "Actor",
                "Artifact SHA-256",
                "Details",
                "Entry hash",
            ]
        )
        self.custody_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.custody_table.horizontalHeader().setStretchLastSection(True)
        self.custody_table.setMaximumHeight(190)
        cases_layout.addWidget(self.custody_table)

        # Reports summary label
        cases_layout.addWidget(QLabel("Reports"))
        self.reports_label = QLabel("No reports")
        cases_layout.addWidget(self.reports_label)

        self.tabs.addTab(cases_tab, "Cases & Evidence")

        # -------------------------------------------------------------
        # Tab 2: Analyze Evidence
        # -------------------------------------------------------------
        analysis_tab = QWidget()
        analysis_layout = QVBoxLayout(analysis_tab)

        evidence_progress_layout = QHBoxLayout()
        self.add_evidence_button = QPushButton("Add Evidence")
        self.evidence_progress_bar = QProgressBar()
        self.evidence_progress_bar.setRange(0, 100)
        self.evidence_progress_bar.setValue(0)
        evidence_progress_layout.addWidget(self.add_evidence_button)
        evidence_progress_layout.addWidget(self.evidence_progress_bar, 1)
        analysis_layout.addLayout(evidence_progress_layout)

        analysis_actions = QHBoxLayout()
        self.run_analysis_button = QPushButton("Run Forensic Analysis")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        analysis_actions.addWidget(self.run_analysis_button)
        analysis_actions.addWidget(self.progress_bar, 1)
        analysis_actions.addWidget(self.cancel_button)
        analysis_layout.addLayout(analysis_actions)

        # Progress & Live Status Row
        progress_layout = QHBoxLayout()
        self.status_label = QLabel("Ready.")
        self.integrity_label = QLabel("Integrity status: not checked")
        progress_layout.addWidget(self.status_label)
        analysis_layout.addLayout(progress_layout)
        analysis_layout.addWidget(self.integrity_label)

        # Participant scoping stays with analysis intake; triage is a separate tab.
        self.results_viewer = ResultsViewerWidget(self)
        self.results_viewer.layout().removeWidget(
            self.results_viewer.scope_options_widget
        )
        analysis_layout.addWidget(self.results_viewer.scope_options_widget)
        self.triage_ready_label = QLabel("Artifact Triage is ready now")
        self.triage_ready_label.hide()
        analysis_layout.addWidget(self.triage_ready_label)

        triage_tab = QWidget()
        triage_layout = QVBoxLayout(triage_tab)
        triage_layout.addWidget(self.results_viewer)

        self.tabs.addTab(analysis_tab, "Analyze Evidence")
        self.tabs.addTab(triage_tab, "Artefact Triage")
        self.tabs.setTabEnabled(2, False)
        layout.addWidget(self.tabs)

        # Connections
        self.new_case_button.clicked.connect(self.new_case_requested)
        self.open_case_button.clicked.connect(self.open_selected_case)
        self.add_evidence_button.clicked.connect(self.add_evidence_to_selected_case)
        self.run_analysis_button.clicked.connect(self.run_analysis_on_selected_case)
        self.verify_button.clicked.connect(self.verify_selected_case)
        self.anchor_button.clicked.connect(self.anchor_selected_case)
        self.export_button.clicked.connect(self.export_selected_case)
        self.refresh_button.clicked.connect(self.refresh)
        self.cancel_button.clicked.connect(self.cancel_analysis)

        self.case_table.itemSelectionChanged.connect(self.show_selected_case)
        self.case_table.cellDoubleClicked.connect(
            lambda _row, _column: self.open_selected_case()
        )

        self.results_viewer.open_html_requested.connect(self.open_html_report)
        self.results_viewer.open_pdf_requested.connect(self.open_pdf_report)
        self.results_viewer.export_pdf_requested.connect(self.export_pdf_report)
        self.results_viewer.export_bundle_requested.connect(
            self.export_verified_case_bundle
        )
        self.results_viewer.analysis_ready.connect(self._on_analysis_ready)
        self.results_viewer.scope_options_checkbox.toggled.connect(
            self._remember_participant_scope
        )
        self.results_viewer.scope_applied.connect(self._on_scope_applied)
        self.results_viewer.scope_cleared.connect(self._on_scope_cleared)

        self.refresh()

    def set_case_store(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self.refresh()

    def set_timezone(self, timezone: str) -> None:
        self.timezone = timezone
        self.show_selected_case()

    def set_default_export_dir(self, directory: str | Path) -> None:
        self.default_export_dir = Path(directory).expanduser()

    def set_temporary_dir(self, directory: str | Path) -> None:
        self.temporary_dir = Path(directory).expanduser()

    def refresh(self, *, skip_analysis_for: str | None = None) -> None:
        cases = self.case_store.list_all()
        self.case_table.setRowCount(len(cases))
        for row, case in enumerate(cases):
            values = (
                case["case_id"],
                case.get("family", ""),
                case.get("interface", ""),
                str(case.get("status", "NOT_ANALYSED")).replace("_", " "),
                case.get("examiner", "unspecified"),
            )
            for column, value in enumerate(values):
                self.case_table.setItem(row, column, QTableWidgetItem(value))
        self.show_selected_case(skip_analysis_for=skip_analysis_for)

    def selected_case_id(self) -> str | None:
        row = self.case_table.currentRow()
        item = self.case_table.item(row, 0) if row >= 0 else None
        return item.text() if item is not None else None

    def show_selected_case(self, *, skip_analysis_for: str | None = None) -> None:
        self.tabs.setTabEnabled(2, False)
        if self.tabs.currentIndex() == 2:
            self.tabs.setCurrentIndex(1)
        case_id = self.selected_case_id()
        if case_id != self._scope_preference_case_id:
            self._scope_preference_case_id = case_id
            self._participant_scope_requested = False
        if not case_id:
            self.selected_case_label.setText("Select a case to view its record.")
            self.evidence_table.setRowCount(0)
            self.custody_table.setRowCount(0)
            self.reports_label.setText("No reports")
            self.results_viewer.clear()
            self.triage_ready_label.hide()
            self.evidence_progress_bar.setValue(0)
            return

        details = self.case_store.case_info(case_id)
        context = details.get("context", details.get("provenance_note", ""))
        self.selected_case_label.setText(
            f"{case_id} · {details.get('authority', 'unspecified')}"
            + (
                " · Anchor: verified"
                if self.case_store.verify_anchor(case_id)
                else " · Anchor: not verified"
            )
            + (f" · Context: {context}" if context else "")
            + (
                f" · Custody warning: {details['custody_error']}"
                if details.get("custody_error")
                else ""
            )
        )
        evidence = details.get("evidence", [])
        self.evidence_table.setRowCount(len(evidence))
        for row, item in enumerate(evidence):
            values = (
                item.get("name", ""),
                str(item.get("bytes", "")),
                item.get("sha256", ""),
                item.get("derived_from", ""),
            )
            for column, value in enumerate(values):
                self.evidence_table.setItem(row, column, QTableWidgetItem(value))
        self._refresh_custody_table(case_id)
        reports = [report["name"] for report in details.get("reports", [])]
        self.reports_label.setText(", ".join(reports) if reports else "No reports")
        self.evidence_progress_bar.setValue(100 if evidence else 0)
        self.triage_ready_label.setVisible(bool(evidence))
        self.results_viewer.scope_options_checkbox.setEnabled(bool(evidence))

        if case_id == skip_analysis_for:
            return

        # Load analysis results if available
        case_root = self.case_store.case_path(case_id)
        if (case_root / "outcome.json").exists() and (case_root / "meta.json").exists():
            try:
                analysis = service.load_analysis(
                    case_id, self.case_store.root, self.timezone
                )
                self.results_viewer.set_analysis(case_id, analysis)
                last_status = analysis.get("meta", {}).get(
                    "custody_summary", {}
                ).get("integrity_status", "NOT RECORDED")
                self.integrity_label.setText(
                    f"Last analysis integrity: {last_status}"
                )
            except Exception as error:
                self.results_viewer.clear()
                self.results_viewer.case_id = case_id
                self.status_label.setText(f"Could not load analysis: {error}")
                self.results_viewer.scope_options_checkbox.setEnabled(bool(evidence))
        else:
            self.results_viewer.clear()
            self.results_viewer.case_id = case_id
            self.integrity_label.setText("Integrity status: not checked")
            self.results_viewer.scope_options_checkbox.setEnabled(bool(evidence))

    def _refresh_custody_table(self, case_id: str) -> None:
        try:
            events = self.case_store.custody(case_id)
        except (OSError, ValueError) as error:
            self.custody_table.setRowCount(1)
            self.custody_table.setItem(
                0, 2, QTableWidgetItem(f"Could not read custody log: {error}")
            )
            return
        self.custody_table.setRowCount(len(events))
        for row, event in enumerate(events):
            if not isinstance(event, dict):
                self.custody_table.setItem(
                    row, 2, QTableWidgetItem("Malformed non-object entry")
                )
                continue
            details = event.get("details", event.get("detail", {}))
            if not isinstance(details, dict):
                details = {"malformed_details": repr(details)}
            values = (
                str(event.get("sequence", row + 1)),
                str(event.get("timestamp", event.get("t", ""))),
                str(event.get("action", "")),
                str(event.get("actor", "")),
                str(event.get("artifact_sha256", details.get("sha256", ""))),
                json.dumps(details, sort_keys=True, ensure_ascii=False),
                str(event.get("entry_hash", event.get("hash", ""))),
            )
            for column, value in enumerate(values):
                self.custody_table.setItem(row, column, QTableWidgetItem(value))

    def _on_scope_applied(self, case_id: str, _analysis: dict[str, Any]) -> None:
        if self.results_viewer.case_id != case_id:
            return
        self.tabs.setTabEnabled(2, True)
        self.tabs.setCurrentIndex(2)

    def _remember_participant_scope(self, checked: bool) -> None:
        self._participant_scope_requested = checked

    def _on_analysis_ready(self, case_id: str) -> None:
        if self.results_viewer.case_id == case_id:
            if self._participant_scope_requested:
                blocker = QSignalBlocker(self.results_viewer.scope_options_checkbox)
                self.results_viewer.scope_options_checkbox.setChecked(True)
                del blocker
                self.results_viewer.scope_group.show()
            self.tabs.setTabEnabled(2, True)

    def _on_scope_cleared(self, case_id: str) -> None:
        if self.results_viewer.case_id != case_id:
            return
        self.tabs.setTabEnabled(2, True)
        self.tabs.setCurrentIndex(1)

    def open_selected_case(self) -> None:
        case_id = self.selected_case_id()
        if case_id:
            self.tabs.setCurrentIndex(1)
            self.case_opened.emit(case_id)

    def add_evidence_to_selected_case(self) -> None:
        case_id = self.selected_case_id()
        if not case_id:
            QMessageBox.information(
                self, "Add Evidence", "Please select a case from the table first."
            )
            return

        try:
            case_info = self.case_store.case_info(case_id)
        except Exception as error:
            QMessageBox.critical(self, "Add Evidence Failed", str(error))
            return

        dialog = AddEvidenceDialog(
            default_timezone=case_info.get("tz") or self.timezone,
            case_metadata=case_info,
            parent=self,
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        values = dialog.values()
        files = values["files"]
        if not files:
            return

        try:
            case = self.case_store.get_case(case_id)
            intake_dir = case.root / "intake"
            intake_dir.mkdir(exist_ok=True)

            copied = []
            self.evidence_progress_bar.setValue(0)
            for index, src in enumerate(files, start=1):
                dest = intake_dir / src.name
                if src.resolve() != dest.resolve():
                    atomic_copy_file(src, dest)
                case.add_evidence(dest, surface=values["interface"])
                copied.append(dest)
                self.evidence_progress_bar.setValue(
                    round(index * 100 / len(files))
                )

            case.log(
                "intake",
                family=values["family"],
                interface=values["interface"],
                acquisition_detail=values.get("acquisition_detail", ""),
                context=values.get("context", values.get("provenance_note", "")),
                timezone=values["timezone"],
            )
            self.timezone = values["timezone"]
            QMessageBox.information(
                self,
                "Evidence Registered",
                f"Successfully registered {len(copied)} evidence file(s) into case {case_id}.",
            )
            self.refresh()
        except Exception as error:
            QMessageBox.critical(self, "Add Evidence Failed", str(error))

    def run_analysis_on_selected_case(self) -> None:
        case_id = self.selected_case_id()
        if not case_id:
            QMessageBox.information(
                self, "Run Forensic Analysis", "Please select a case from the table first."
            )
            return

        case_info = self.case_store.case_info(case_id)
        case = self.case_store.get_case(case_id)
        intake_dir = case.root / "intake"
        files = (
            [path for path in intake_dir.iterdir() if path.is_file()]
            if intake_dir.exists()
            else []
        )

        if not files:
            QMessageBox.warning(
                self,
                "No Evidence",
                "This case does not have evidence files registered in its intake folder.\n"
                "Please click 'Add Evidence' to attach evidence files before analyzing.",
            )
            return

        family = case_info.get("family") or "Fitbit / Google Pixel Watch"
        interface = case_info.get("interface") or "cloud"
        tz = case_info.get("tz") or self.timezone

        self._set_running_state(True)
        self.tabs.setCurrentIndex(1)
        self.status_label.setText("Starting forensic analysis…")
        self.progress_bar.setValue(0)

        self.active_worker = AnalysisWorker(
            case=case,
            files=files,
            family=family,
            interface=interface,
            timezone=tz,
            cases_dir=self.case_store.root,
            parent=self,
        )
        self.active_worker.progress.connect(self._on_worker_progress)
        self.active_worker.finished.connect(self._on_worker_finished)
        self.active_worker.failed.connect(self._on_worker_failed)
        self.active_worker.cancelled.connect(self._on_worker_cancelled)
        self.active_worker.start()

    def run_fitbit_demo(self) -> None:
        demo_dir = find_demo_dir()
        if not demo_dir.exists():
            QMessageBox.critical(
                self,
                "Demo Data Not Found",
                f"Could not locate demo data directory at:\n{demo_dir}",
            )
            return

        self._set_running_state(True)
        self.tabs.setCurrentIndex(1)
        self.status_label.setText("Preparing 1-click Fitbit demo…")
        self.progress_bar.setValue(0)

        self.active_worker = DemoAnalysisWorker(
            cases_dir=self.case_store.root,
            demo_dir=demo_dir,
            timezone=self.timezone,
            parent=self,
        )
        self.active_worker.progress.connect(self._on_worker_progress)
        self.active_worker.finished.connect(self._on_demo_finished)
        self.active_worker.failed.connect(self._on_worker_failed)
        self.active_worker.cancelled.connect(self._on_worker_cancelled)
        self.active_worker.start()

    def cancel_analysis(self) -> None:
        if self.active_worker and self.active_worker.isRunning():
            self.status_label.setText("Cancelling analysis…")
            self.active_worker.cancel()

    def _on_worker_progress(self, stage: str, message: str, percent: int) -> None:
        if percent >= 0:
            self.progress_bar.setValue(percent)
        self.status_label.setText(f"[{stage.upper()}] {message}")

    def _on_worker_finished(self, analysis: dict[str, Any]) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(100)
        integrity = analysis.get("meta", {}).get("custody_summary", {}).get(
            "integrity_status", "UNAVAILABLE"
        )
        self.integrity_label.setText(f"Integrity status: {integrity}")
        self.status_label.setText("Forensic analysis completed.")
        case_id = analysis.get("meta", {}).get("case_id") or self.selected_case_id()
        self.refresh(skip_analysis_for=case_id)
        if case_id:
            self.results_viewer.set_analysis(case_id, analysis)

    def _on_demo_finished(self, analysis: dict[str, Any]) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(100)
        integrity = analysis.get("meta", {}).get("custody_summary", {}).get(
            "integrity_status", "UNAVAILABLE"
        )
        self.integrity_label.setText(f"Integrity status: {integrity}")
        self.status_label.setText("Fitbit demo analysis completed.")
        case_id = analysis.get("meta", {}).get("case_id")
        self.refresh()
        if case_id:
            # Select new demo case in table
            for row in range(self.case_table.rowCount()):
                item = self.case_table.item(row, 0)
                if item and item.text() == case_id:
                    self.case_table.selectRow(row)
                    break
            self.results_viewer.set_analysis(case_id, analysis)

    def _on_worker_failed(self, error: str) -> None:
        self._set_running_state(False)
        if any(
            marker in error.lower()
            for marker in ("verification failed", "mismatch", "invalid custody ledger")
        ):
            self.integrity_label.setText("Integrity status: FAILED — analysis refused")
        self.status_label.setText(f"Analysis failed: {error}")
        QMessageBox.critical(self, "Analysis Execution Failed", error)

    def _on_worker_cancelled(self) -> None:
        self._set_running_state(False)
        self.status_label.setText("Analysis cancelled by examiner.")

    def _set_running_state(self, running: bool) -> None:
        self.new_case_button.setEnabled(not running)
        self.open_case_button.setEnabled(not running)
        self.add_evidence_button.setEnabled(not running)
        self.run_analysis_button.setEnabled(not running)
        self.verify_button.setEnabled(not running)
        self.anchor_button.setEnabled(not running)
        self.export_button.setEnabled(not running)
        self.refresh_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)

    def verify_case(self, case_id: str) -> bool:
        return self.case_store.verify(case_id)

    def verify_selected_case(self) -> None:
        case_id = self.selected_case_id()
        if not case_id:
            QMessageBox.information(
                self, "Verify custody chain", "Select a case first."
            )
            return
        try:
            verification = self.case_store.verify_chain(case_id)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Verification failed", str(error))
            return
        if verification.valid:
            case = self.case_store.get_case(case_id)
            case.log(
                "MANUAL_VERIFICATION",
                valid=True,
                entries_checked=verification.entries_checked,
                head_hash=verification.head_hash,
            )
            message = "Custody chain is valid."
            icon = QMessageBox.Icon.Information
        else:
            message = (
                "Custody chain verification failed at entry "
                f"{verification.first_broken_sequence}: {verification.reason}"
            )
            icon = QMessageBox.Icon.Warning
            log.warning(
                "Manual custody verification failed for case %s at entry %s: %s",
                case_id,
                verification.first_broken_sequence,
                verification.reason,
            )
        QMessageBox(icon, "Verify custody chain", message, parent=self).exec()
        self._refresh_custody_table(case_id)

    def anchor_selected_case(self) -> None:
        case_id = self.selected_case_id()
        if not case_id:
            QMessageBox.information(
                self, "Anchor custody head", "Select a case first."
            )
            return
        try:
            entry = self.case_store.anchor(case_id)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Anchoring failed", str(error))
            return
        self.show_selected_case()
        QMessageBox.information(
            self,
            "Demo anchor recorded",
            "The local demo anchor recorded ledger head "
            f"{entry['details']['head_hash']}.\n\n"
            "This local receipt is not an external timestamp proof. External "
            "anchoring can show the log existed unchanged at that time, but it "
            "does not prove evidence was authentic when acquired.",
        )

    def export_case(self, case_id: str, destination: str) -> None:
        self.case_store.bundle_to_path(case_id, destination)

    def export_selected_case(self) -> None:
        self.export_verified_case_bundle(self.selected_case_id() or "")

    def _analysis_for_report(self, case_id: str) -> dict[str, Any]:
        analysis = self.results_viewer.analysis_for_report(case_id)
        if analysis is not None:
            return analysis
        return service.load_analysis(
            case_id, self.case_store.root, self.timezone
        )

    def open_html_report(self, case_id: str) -> None:
        if not case_id:
            return
        try:
            case_path = self.case_store.case_path(case_id)
            analysis = self._analysis_for_report(case_id)
            if analysis.get("scope"):
                html_path = case_path / "report_scoped.html"
                atomic_write_text(html_path, analysis["html"])
                service.record_generated_artifact(
                    self.case_store.get_case(case_id),
                    html_path,
                    analysis["meta"],
                    action="REPORT_GENERATED",
                )
            else:
                html_path = case_path / "report.html"
                if not html_path.exists():
                    atomic_write_text(html_path, analysis["html"])
                    service.record_generated_artifact(
                        self.case_store.get_case(case_id),
                        html_path,
                        analysis["meta"],
                        action="REPORT_GENERATED",
                    )
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(html_path.resolve())))
        except Exception as error:
            QMessageBox.critical(self, "Open HTML Report Failed", str(error))

    def open_pdf_report(self, case_id: str) -> None:
        if not case_id:
            return
        try:
            case_path = self.case_store.case_path(case_id)
            analysis = self._analysis_for_report(case_id)
            if analysis.get("scope"):
                pdf_path = case_path / "report_scoped.pdf"
                pdf_bytes = service.build_pdf_for_analysis(analysis)
                atomic_write_bytes(pdf_path, pdf_bytes)
                service.record_generated_artifact(
                    self.case_store.get_case(case_id),
                    pdf_path,
                    analysis["meta"],
                    action="REPORT_GENERATED",
                )
            else:
                pdf_path = case_path / "report.pdf"
                if not pdf_path.exists():
                    pdf_bytes = service.build_pdf_for_analysis(analysis)
                    atomic_write_bytes(pdf_path, pdf_bytes)
                    service.record_generated_artifact(
                        self.case_store.get_case(case_id),
                        pdf_path,
                        analysis["meta"],
                        action="REPORT_GENERATED",
                    )
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(pdf_path.resolve())))
        except Exception as error:
            QMessageBox.critical(self, "Open PDF Report Failed", str(error))

    def export_pdf_report(self, case_id: str) -> None:
        if not case_id:
            return
        try:
            case_path = self.case_store.case_path(case_id)
            analysis = self._analysis_for_report(case_id)
            if analysis.get("scope"):
                pdf_path = case_path / "report_scoped.pdf"
                pdf_bytes = service.build_pdf_for_analysis(analysis)
                atomic_write_bytes(pdf_path, pdf_bytes)
                service.record_generated_artifact(
                    self.case_store.get_case(case_id),
                    pdf_path,
                    analysis["meta"],
                    action="REPORT_GENERATED",
                )
            else:
                pdf_path = case_path / "report.pdf"
                if not pdf_path.exists():
                    pdf_bytes = service.build_pdf_for_analysis(analysis)
                    atomic_write_bytes(pdf_path, pdf_bytes)
                    service.record_generated_artifact(
                        self.case_store.get_case(case_id),
                        pdf_path,
                        analysis["meta"],
                        action="REPORT_GENERATED",
                    )

            dest, _ = QFileDialog.getSaveFileName(
                self,
                "Export PDF Report",
                str(self.default_export_dir / f"{case_id}_report.pdf"),
                "PDF Documents (*.pdf)",
            )
            if dest:
                atomic_copy_file(pdf_path, dest)
                export_hash, export_size = sha256_file(dest)
                case = self.case_store.get_case(case_id)
                if case.verify():
                    case.log(
                        "EXPORT",
                        artifact_id=Path(dest).name,
                        artifact_sha256=export_hash,
                        path=str(Path(dest).resolve()),
                        bytes=export_size,
                        export_type="report",
                    )
                else:
                    log.warning(
                        "Exported report with invalid custody chain: %s (%s)",
                        case_id,
                        dest,
                    )
                QMessageBox.information(
                    self, "PDF Report Exported", f"Report saved to:\n{dest}"
                )
        except Exception as error:
            QMessageBox.critical(self, "Export PDF Failed", str(error))

    def export_verified_case_bundle(self, case_id: str) -> None:
        if not case_id:
            QMessageBox.information(
                self, "Export Verified Case Bundle", "Select a case first."
            )
            return

        try:
            verified = self.case_store.verify(case_id)
            if not verified:
                reply = QMessageBox.warning(
                    self,
                    "Custody Verification Failed",
                    "The case custody chain failed cryptographic verification.\n"
                    "Do you still want to export the bundle?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if reply != QMessageBox.StandardButton.Yes:
                    log.warning(
                        "Case bundle export refused after custody verification failed: %s",
                        case_id,
                    )
                    return

            dest, _ = QFileDialog.getSaveFileName(
                self,
                "Export Verified Case Bundle",
                str(self.default_export_dir / f"{case_id}.zip"),
                "ZIP archives (*.zip)",
            )
            if not dest:
                return

            self.temporary_dir.mkdir(parents=True, exist_ok=True)
            temporary_bundle = self.temporary_dir / (
                f"{case_id}-{uuid.uuid4().hex}.zip"
            )
            try:
                self.case_store.bundle_to_path(case_id, temporary_bundle)
                atomic_copy_file(temporary_bundle, dest)
                export_hash, export_size = sha256_file(dest)
                if verified:
                    self.case_store.get_case(case_id).log(
                        "EXPORT",
                        artifact_id=Path(dest).name,
                        artifact_sha256=export_hash,
                        path=str(Path(dest).resolve()),
                        bytes=export_size,
                        export_type="case_bundle",
                    )
                else:
                    log.warning(
                        "Exported case bundle despite invalid custody chain: %s (%s)",
                        case_id,
                        dest,
                    )
            finally:
                if temporary_bundle.exists():
                    temporary_bundle.unlink()
            verification_note = (
                "Cryptographic custody chain verified."
                if verified
                else "WARNING: Custody chain could not be verified."
            )
            QMessageBox.information(
                self,
                "Export Complete",
                f"Case bundle exported successfully to:\n{dest}\n\n{verification_note}",
            )
        except Exception as error:
            QMessageBox.critical(self, "Export Failed", str(error))
