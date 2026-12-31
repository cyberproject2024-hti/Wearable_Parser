from __future__ import annotations

import json
import hashlib
import logging
import os
import uuid
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSignalBlocker, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QProgressDialog,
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
)
from desktop.custody_log import format_custody_activity
from desktop.workers import AnalysisWorker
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
        self.live_profile = QComboBox()
        self.live_profile.addItem("Select device profile…", "")
        self.live_profile.addItem("Rooted Android", "rooted_android")
        self.live_profile.addItem("Non-rooted Android", "non_rooted_android")
        self.live_profile.addItem("Non-jailbroken iPhone", "non_jailbroken_iphone")
        self.live_profile.addItem("Jailbroken iPhone", "jailbroken_iphone")
        self.live_connect_group = QGroupBox("Connect your device")
        live_connect_layout = QFormLayout(self.live_connect_group)
        live_connect_layout.addRow("Device type", self.live_profile)
        self.live_connect_group.setVisible(False)
        self.context = QPlainTextEdit()
        self.context.setMaximumHeight(90)
        layout.addRow("Case ID (optional)", self.case_id)
        layout.addRow("Examiner", self.examiner)
        layout.addRow("Requesting officer / reference", self.authority)
        layout.addRow("Wearable family", self.family)
        layout.addRow("Acquisition interface", self.interface)
        self.acquisition_detail_label = QLabel("Acquisition type")
        layout.addRow(self.acquisition_detail_label, self.acquisition_detail)
        layout.addRow(self.live_connect_group)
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
        is_live = interface == "live"
        self.live_connect_group.setVisible(is_live)
        self.acquisition_detail_label.setVisible(not is_live)
        self.acquisition_detail.setVisible(not is_live)

    def accept(self) -> None:
        if (
            self.interface.currentData() == "live"
            and not self.live_profile.currentData()
        ):
            QMessageBox.warning(
                self,
                "Device Profile Required",
                "Select a device profile for live acquisition.",
            )
            return
        super().accept()

    def values(self) -> dict[str, str]:
        return {
            "case_id": self.case_id.text().strip(),
            "examiner": self.examiner.text().strip(),
            "authority": self.authority.text().strip(),
            "family": self.family.currentText(),
            "interface": self.interface.currentData(),
            "acquisition_detail": self.acquisition_detail.currentText(),
            "live_acquisition_profile": self.live_profile.currentData(),
            "context": self.context.toPlainText().strip(),
        }


class CaseManagementPage(QWidget):
    new_case_requested = Signal()
    case_opened = Signal(str)
    home_requested = Signal()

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
        self.active_worker: AnalysisWorker | None = None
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
        self.results_viewer.scope_applied.connect(self._on_scope_applied)
        self.results_viewer.scope_cleared.connect(self._on_scope_cleared)
        self.results_viewer.scope_options_toggled.connect(
            self._on_scope_options_toggled
        )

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

    def _on_scope_options_toggled(
        self, case_id: str, checked: bool, details: dict[str, Any]
    ) -> None:
        self._scope_preference_case_id = case_id
        self._participant_scope_requested = checked
        try:
            service.record_custody_action(
                self.case_store.get_case(case_id),
                "TRIAGE_WINDOW_TOGGLED",
                **{
                    **details,
                    "checked": checked,
                    "time_window_enabled": checked,
                },
            )
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Custody Log Failed", str(error))
        self._refresh_custody_table(case_id)

    def _on_scope_applied(self, case_id: str, analysis: dict[str, Any]) -> None:
        if self.results_viewer.case_id != case_id:
            return
        scope = analysis.get("scope", {})
        try:
            service.record_custody_action(
                self.case_store.get_case(case_id),
                "TRIAGE_WINDOW_APPLIED",
                start_local=scope.get("start_local", ""),
                end_local=scope.get("end_local", ""),
                timezone=scope.get("timezone", self.timezone),
                participant_label=scope.get("participant_id", ""),
            )
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Custody Log Failed", str(error))
        self._refresh_custody_table(case_id)
        self.tabs.setTabEnabled(2, True)
        self.tabs.setCurrentIndex(2)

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
        try:
            service.record_custody_action(
                self.case_store.get_case(case_id),
                "TRIAGE_WINDOW_CLEARED",
            )
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Custody Log Failed", str(error))
        self._refresh_custody_table(case_id)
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
        files = list(values["files"])
        live_result = None
        if values.get("live_data_acquisition", False):
            live_files, live_result = self._run_live_acquisition(
                case_id, case_info, values.get("live_acquisition_profile", "")
            )
            if live_result is None:
                return
            files.extend(live_files)
            if live_result.status.value not in {"ready", "partial"}:
                QMessageBox.warning(
                    self,
                    "Live Acquisition",
                    f"{live_result.status.value.upper()}: {live_result.message}",
                )
        if not files:
            if live_result is not None:
                try:
                    case = self.case_store.get_case(case_id)
                    case.log(
                        "LIVE_ACQUISITION_RESULT",
                        profile=values.get("live_acquisition_profile"),
                        status=live_result.status.value,
                        partial=live_result.partial,
                        message=live_result.message,
                        files=[],
                        details=live_result.details,
                    )
                    self.refresh()
                except (OSError, ValueError) as error:
                    QMessageBox.critical(self, "Custody Log Failed", str(error))
            return

        try:
            case = self.case_store.get_case(case_id)
            intake_dir = case.root / "intake"
            intake_dir.mkdir(exist_ok=True)

            copied = []
            self.evidence_progress_bar.setValue(0)
            for index, src in enumerate(files, start=1):
                try:
                    relative = src.relative_to(intake_dir).as_posix()
                except ValueError:
                    relative = src.name
                if (
                    not relative
                    or "\\" in relative
                    or relative.startswith("/")
                    or ".." in Path(relative).parts
                ):
                    raise ValueError("Unsafe evidence registration path.")
                dest = (
                    src
                    if src.resolve().is_relative_to(intake_dir.resolve())
                    else intake_dir / Path(*relative.split("/"))
                )
                if dest.exists() and src.resolve() != dest.resolve():
                    suffix = 2
                    while True:
                        candidate = dest.with_name(
                            f"{dest.stem}_{suffix}{dest.suffix}"
                        )
                        if not candidate.exists():
                            dest = candidate
                            break
                        suffix += 1
                if src.resolve() != dest.resolve():
                    atomic_copy_file(src, dest)
                case.add_evidence(
                    dest,
                    surface=values["interface"],
                    acquisition_method="manual_upload",
                )
                copied.append(dest)
                self.evidence_progress_bar.setValue(
                    round(index * 100 / len(files))
                )

            case.log(
                "intake",
                family=values["family"],
                interface=(
                    "live"
                    if live_result is not None and not values["files"]
                    else values["interface"]
                ),
                acquisition_detail=values.get("acquisition_detail", ""),
                context=values.get("context", values.get("provenance_note", "")),
                timezone=values["timezone"],
                live_acquisition_profile=values.get("live_acquisition_profile", ""),
            )
            if live_result is not None:
                live_files_relative = []
                for path in live_result.files:
                    try:
                        live_files_relative.append(
                            path.relative_to(intake_dir).as_posix()
                        )
                    except ValueError:
                        live_files_relative.append(path.name)
                case.log(
                    "LIVE_ACQUISITION_RESULT",
                    profile=values.get("live_acquisition_profile"),
                    status=live_result.status.value,
                    partial=live_result.partial,
                    message=live_result.message,
                    files=live_files_relative,
                    files_sha256=live_result.sha256,
                    details=live_result.details,
                )
            self.timezone = values["timezone"]
            self.refresh()
            if live_result is not None and copied:
                self._offer_live_acquisition_next_step(
                    case_id,
                    copied,
                    live_result.message,
                    live_result.details.get("download_directory"),
                )
            else:
                QMessageBox.information(
                    self,
                    "Evidence Registered",
                    f"Successfully registered {len(copied)} evidence file(s) into case {case_id}.",
                )
        except Exception as error:
            QMessageBox.critical(self, "Add Evidence Failed", str(error))

    def acquire_live_for_case(self, case_id: str, profile: str) -> None:
        case_info = self.case_store.case_info(case_id)
        files, result = self._run_live_acquisition(case_id, case_info, profile)
        if result is None:
            return

        try:
            case = self.case_store.get_case(case_id)
            manifest = result.details.get("acquisition_manifest")
            manifest_files = (
                {
                    str(item.get("path")): str(
                        item.get("acquisition_method", "user_export")
                    )
                    for item in manifest.get("files", [])
                    if isinstance(item, dict) and item.get("path")
                }
                if isinstance(manifest, dict)
                else {}
            )
            package_root = (
                case.root / Path(*str(manifest["package_path"]).split("/"))
                if isinstance(manifest, dict)
                else None
            )
            for path in files:
                if package_root is None:
                    raise ValueError(
                        "Live evidence cannot be registered without its provenance manifest."
                    )
                relative = path.relative_to(package_root).as_posix()
                method = manifest_files.get(relative)
                if method is None:
                    raise ValueError(
                        f"Live evidence is missing its acquisition method: {relative}"
                    )
                case.add_evidence(
                    path,
                    surface="live",
                    acquisition_method=method,
                )
            intake_dir = case.root / "intake"
            relative_files = []
            for path in files:
                try:
                    relative_files.append(path.relative_to(intake_dir).as_posix())
                except ValueError:
                    relative_files.append(path.name)
            case.log(
                "LIVE_ACQUISITION_RESULT",
                profile=profile,
                status=result.status.value,
                partial=result.partial,
                message=result.message,
                files=relative_files,
                files_sha256=result.sha256,
                details={
                    key: value
                    for key, value in result.details.items()
                    if key != "acquisition_manifest"
                },
            )
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Evidence Registration Failed", str(error))
            return

        self.refresh()
        if not files:
            QMessageBox.warning(
                self,
                "Live Acquisition",
                f"{result.status.value.upper()}: {result.message}",
            )
            return
        manifest = result.details.get("acquisition_manifest", {})
        selected = manifest.get("selected_options", {})
        summary = "\n".join(
            value
            for value in (
                result.message,
                f"Profile: {profile}",
                "Selected exports: "
                + (
                    ", ".join(selected.get("selected_exports", []))
                    if selected.get("selected_exports")
                    else "none"
                ),
                "Device/app context: "
                + (
                    "included"
                    if selected.get("include_device_context", True)
                    else "not included"
                ),
                "Health records: analysis pending"
                if result.details.get("health_files_extracted") is None
                else f"Health files extracted: {result.details['health_files_extracted']}",
                f"Manifest SHA-256: {result.details.get('manifest_sha256', 'unavailable')}",
            )
            if value
        )
        self._offer_live_acquisition_next_step(
            case_id,
            files,
            summary,
            result.details.get("download_directory"),
        )

    def _offer_live_acquisition_next_step(
        self,
        case_id: str,
        files: list[Path],
        acquisition_message: str,
        download_directory: str | Path | None = None,
    ) -> None:
        prompt = QMessageBox(self)
        prompt.setWindowTitle("Evidence acquired")
        prompt.setText("Start forensic analysis?")
        prompt.setInformativeText(
            f"{len(files)} file(s) were saved to the selected download folder:\n"
            f"{download_directory or 'Not exported'}\n\n"
            f"A custody copy is also stored in:\n"
            f"{self.case_store.case_path(case_id) / 'intake'}\n\n"
            f"{acquisition_message}"
        )
        analysis_button = prompt.addButton(
            "Yes", QMessageBox.ButtonRole.YesRole
        )
        home_button = prompt.addButton("No", QMessageBox.ButtonRole.NoRole)
        prompt.setDefaultButton(analysis_button)
        prompt.exec()

        if prompt.clickedButton() == analysis_button:
            self.tabs.setCurrentIndex(1)
            self.status_label.setText(
                "Acquired evidence is registered and ready for forensic analysis."
            )
            self.case_opened.emit(case_id)
            return
        if prompt.clickedButton() == home_button:
            self.home_requested.emit()

    def _save_live_acquisition_audit(
        self, case, audit, audit_start: int, acquisition_id: str
    ) -> None:
        entries = audit.snapshot(audit_start)
        audit_bytes = b"".join(
            json.dumps(entry, sort_keys=True, default=str).encode("utf-8") + b"\n"
            for entry in entries
        )
        audit_digest = hashlib.sha256(audit_bytes).hexdigest()
        acquisition_dir = case.root / "acquisitions" / acquisition_id
        acquisition_dir.mkdir(parents=True, exist_ok=False)
        audit_path = acquisition_dir / "live_acquisition.jsonl"
        atomic_write_bytes(audit_path, audit_bytes)
        for entry in entries:
            case.log(
                "LIVE_ACQUISITION_AUDIT_EVENT",
                acquisition_id=acquisition_id,
                audit_action=entry.get("action", "unknown"),
                acquisition_audit=entry,
            )
        case.log(
            "LIVE_ACQUISITION_AUDIT_LINK",
            acquisition_id=acquisition_id,
            audit_path=audit_path.relative_to(case.root).as_posix(),
            audit_log_sha256=audit_digest,
            audit_entries=len(entries),
        )

    def _save_live_acquisition_files(
        self,
        case,
        sources: list[Path],
        staging_dir: Path,
        download_parent: Path,
        acquisition_id: str,
        audit,
        audit_start: int,
        result,
        status: QProgressDialog,
    ) -> tuple[list[Path], Path]:
        from live_acquisition.manifest import (
            canonical_manifest_bytes,
            manifest_sha256,
            package_sha256,
        )

        intake_dir = case.root / "intake"
        case_output_dir = intake_dir / f"LIVE_{acquisition_id}"
        download_dir = (
            download_parent / f"WearableParser_LiveEvidence_{acquisition_id}"
        )
        manifest = result.details.get("acquisition_manifest")
        if not isinstance(manifest, dict):
            raise ValueError("The acquisition did not provide a provenance manifest.")
        if manifest.get("acquisition_id") != acquisition_id:
            raise ValueError("The acquisition manifest identifier did not match.")
        manifest["package_path"] = f"intake/LIVE_{acquisition_id}"
        manifest_files = {
            str(item.get("path")): item
            for item in manifest.get("files", [])
            if isinstance(item, dict) and item.get("path")
        }
        case_output_dir.mkdir(parents=True, exist_ok=False)
        copied = []
        exported = []
        custody_started = False
        try:
            download_dir.mkdir(parents=True, exist_ok=False)
            for index, source in enumerate(sources, start=1):
                status.setLabelText(
                    f"Download: saving file {index} of {len(sources)}..."
                )
                QApplication.processEvents()
                try:
                    relative = source.relative_to(staging_dir).as_posix()
                except ValueError:
                    relative = source.name
                if (
                    not relative
                    or "\\" in relative
                    or relative.startswith("/")
                    or ".." in Path(relative).parts
                ):
                    raise ValueError("Unsafe acquisition output path.")
                relative_parts = Path(*relative.split("/"))
                case_target = case_output_dir / relative_parts
                download_target = download_dir / relative_parts
                case_target.parent.mkdir(parents=True, exist_ok=True)
                download_target.parent.mkdir(parents=True, exist_ok=True)
                atomic_copy_file(source, case_target)
                atomic_copy_file(source, download_target)
                expected = manifest_files.get(relative)
                if expected is None:
                    raise ValueError(
                        f"Acquired file is missing from the manifest: {relative}"
                    )
                actual_hash, actual_size = sha256_file(case_target)
                if (
                    actual_hash != expected.get("sha256_host")
                    or actual_size != expected.get("bytes")
                ):
                    raise ValueError(
                        f"Acquired file did not match its manifest: {relative}"
                    )
                expected["sha256_intake"] = actual_hash
                copied.append(case_target)
                exported.append(download_target)

            if set(manifest_files) != {
                path.relative_to(case_output_dir).as_posix() for path in copied
            }:
                raise ValueError(
                    "The acquired file set did not match the provenance manifest."
                )
            manifest["package_sha256"] = package_sha256(
                manifest.get("files", [])
            )
            manifest_bytes = canonical_manifest_bytes(manifest)
            manifest_digest = manifest_sha256(manifest)
            acquisition_dir = case.root / "acquisitions" / acquisition_id
            acquisition_dir.mkdir(parents=True, exist_ok=False)
            manifest_path = acquisition_dir / "manifest.json"
            atomic_write_bytes(manifest_path, manifest_bytes)

            audit_entries = audit.snapshot(audit_start)
            audit_bytes = b"".join(
                json.dumps(entry, sort_keys=True, default=str).encode("utf-8")
                + b"\n"
                for entry in audit_entries
            )
            audit_digest = hashlib.sha256(audit_bytes).hexdigest()
            audit_path = acquisition_dir / "live_acquisition.jsonl"
            atomic_write_bytes(audit_path, audit_bytes)
            custody_started = True
            for entry in audit_entries:
                case.log(
                    "LIVE_ACQUISITION_AUDIT_EVENT",
                    acquisition_id=acquisition_id,
                    audit_action=entry.get("action", "unknown"),
                    acquisition_audit=entry,
                )
            case.log(
                "LIVE_ACQUISITION_AUDIT_LINK",
                acquisition_id=acquisition_id,
                audit_path=audit_path.relative_to(case.root).as_posix(),
                audit_log_sha256=audit_digest,
                audit_entries=len(audit_entries),
                manifest_path=manifest_path.relative_to(case.root).as_posix(),
                manifest_sha256=manifest_digest,
                package_path=manifest["package_path"],
            )
            case.log(
                "LIVE_ACQUISITION_MANIFEST",
                acquisition_id=acquisition_id,
                manifest_path=manifest_path.relative_to(case.root).as_posix(),
                manifest_sha256=manifest_digest,
                package_path=manifest["package_path"],
                acquisition_method=manifest.get("acquisition_method"),
                file_count=len(manifest_files),
            )
            case.log(
                "LIVE_EVIDENCE_EXPORTED",
                destination=str(download_dir.resolve()),
                files=[path.relative_to(download_dir).as_posix() for path in exported],
            )
            result.details["manifest_sha256"] = manifest_digest
            result.details["manifest_path"] = str(
                manifest_path.relative_to(case.root).as_posix()
            )
            result.details["audit_log_sha256"] = audit_digest
        except Exception as error:
            import shutil

            cleanup_errors = []
            cleanup_targets = [case_output_dir, download_dir]
            if not custody_started:
                cleanup_targets.append(case.root / "acquisitions" / acquisition_id)
            for output_dir in cleanup_targets:
                if output_dir.exists():
                    try:
                        shutil.rmtree(output_dir)
                    except OSError as cleanup_error:
                        cleanup_errors.append(
                            f"{output_dir}: {cleanup_error}"
                        )
            if cleanup_errors:
                raise RuntimeError(
                    f"Could not roll back failed evidence export ({error}); "
                    + "; ".join(cleanup_errors)
                ) from error
            raise
        return copied, download_dir

    def _run_live_acquisition(
        self, case_id: str, case_info: dict, profile: str
    ) -> tuple[list[Path], Any | None]:
        from live_acquisition.models import AcquisitionResult, DeviceStatus
        from live_acquisition.service import validate_acquisition_profile

        authority, accepted = QInputDialog.getText(
            self,
            "Legal authority or consent",
            "Enter the authority/consent reference for this acquisition:",
            text=str(case_info.get("authority") or ""),
        )
        authority = authority.strip()
        if not accepted or not authority:
            QMessageBox.information(
                self, "Live Acquisition", "An authority/consent reference is required."
            )
            return [], None
        consent = QMessageBox.question(
            self,
            "Confirm legal authority",
            "I confirm I have legal authority or the device owner's informed consent "
            "to acquire data from the selected device.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if consent != QMessageBox.StandardButton.Yes:
            return [], None

        try:
            case = self.case_store.get_case(case_id)
            case.log(
                "LIVE_ACQUISITION_AUTHORITY_CONFIRMED",
                authority_reference=authority,
                consent_confirmed=True,
            )
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Custody Log Failed", str(error))
            return [], None

        if profile == "rooted_android":
            return [], AcquisitionResult(
                DeviceStatus.UNSUPPORTED,
                "Rooted Android acquisition is not implemented; no root or su commands are run.",
            )
        if profile == "jailbroken_iphone":
            return [], AcquisitionResult(
                DeviceStatus.UNSUPPORTED,
                "Jailbroken iPhone filesystem acquisition is not implemented.",
            )

        from live_acquisition.audit import AcquisitionAuditLog
        from live_acquisition.policy import assess_device
        from live_acquisition.service import (
            list_exports,
        )

        platform_id = (
            "android"
            if profile in {"rooted_android", "non_rooted_android"}
            else "ios"
        )
        platform = "Android" if platform_id == "android" else "iPhone"
        audit = AcquisitionAuditLog(case.root / "live_acquisition.jsonl")
        audit_start = audit.entry_count
        status = QProgressDialog(
            "Waiting for device connection...", "Cancel", 0, 0, self
        )
        status.setWindowTitle("Live Data Acquisition")
        status.setMinimumDuration(0)
        status.setWindowModality(Qt.WindowModality.WindowModal)
        status.show()
        QApplication.processEvents()
        from desktop.workers import DeviceDiscoveryWorker

        discovery_worker = DeviceDiscoveryWorker(
            platform_id, audit, parent=self
        )
        status.canceled.connect(discovery_worker.cancel)
        discovery_worker.finished.connect(status.close)
        discovery_worker.start()
        status.exec()
        discovery_worker.wait()
        discovery_worker.deleteLater()
        if discovery_worker.error is not None:
            error = discovery_worker.error
            QMessageBox.warning(self, "Device Discovery Failed", str(error))
            return [], None
        devices = discovery_worker.devices
        if not devices:
            if discovery_worker.cancelled:
                return [], None
            QMessageBox.information(
                self,
                "No Device Found",
                f"No {platform} device was detected. Check the cable, trust, and permissions.",
            )
            return [], None

        labels = [
            f"{device.model} — {device.device_id} — OS {device.os_version}"
            for device in devices
        ]
        label, accepted = QInputDialog.getItem(
            self, "Select connected device", "Device", labels, 0, False
        )
        if not accepted:
            return [], None
        device = devices[labels.index(label)]
        try:
            validate_acquisition_profile(device, profile)
        except ValueError as error:
            return [], AcquisitionResult(DeviceStatus.UNSUPPORTED, str(error))
        assessment = assess_device(device)
        export_names: list[str] = []
        export_entries: list[dict] = []
        include_vendor_exports = False
        if platform_id == "android":
            include_vendor_exports = (
                QMessageBox.question(
                    self,
                    "Inspect user-visible exports?",
                    "May the tool recursively list files in the device's Download "
                    "and Documents folders? No files are copied unless you select "
                    "them in the next step.",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                == QMessageBox.StandardButton.Yes
            )
            try:
                exports = list_exports(
                    device,
                    audit,
                    include_vendor_exports=include_vendor_exports,
                )
            except (ImportError, OSError, RuntimeError, ValueError) as error:
                QMessageBox.warning(self, "Device Inspection Failed", str(error))
                return [], None
            export_entries = list(exports)
            export_names = [str(entry["name"]) for entry in export_entries]

        capabilities = (
            "\n".join(f"Can acquire: {value}" for value in assessment.can_acquire)
            or "Can acquire: none"
        )
        limitations = "\n".join(
            f"Cannot acquire: {value}" for value in assessment.cannot_acquire
        )
        if export_names:
            capabilities += "\n\nUser-visible exports found:\n" + "\n".join(export_names)
        details = (
            f"Status: {assessment.status.value.upper()}\n"
            f"Device: {device.model}\nOS: {device.os_version}\n"
            f"Trusted: {device.trusted}; locked: {device.locked}; "
            f"rooted: {device.rooted}; jailbroken: {device.jailbroken}\n"
            f"Encrypted backup enabled: {device.properties.get('backup_encryption', 'not applicable')}\n"
            f"{assessment.reason}\n\n{capabilities}\n\n{limitations}"
        )
        QMessageBox.information(self, "Acquisition scope", details)
        if assessment.status in {
            DeviceStatus.UNSUPPORTED,
            DeviceStatus.DENIED,
            DeviceStatus.DISCONNECTED,
        }:
            return [], AcquisitionResult(assessment.status, assessment.reason)

        selected_exports: list[str] = []
        if platform_id == "android":
            chooser = QDialog(self)
            chooser.setWindowTitle("Select acquisition items")
            chooser_layout = QVBoxLayout(chooser)
            chooser_layout.addWidget(
                QLabel("Select one or more items. Sensitive items are unticked.")
            )
            checkboxes = []
            context_checkbox = QCheckBox(
                "Include read-only device and companion-app context"
            )
            context_checkbox.setChecked(True)
            chooser_layout.addWidget(context_checkbox)
            checkboxes.append(("Device/app context only", context_checkbox))
            for entry in export_entries:
                name = str(entry["name"])
                checkbox = QCheckBox(str(entry.get("display_name", name)))
                if entry.get("sensitive"):
                    checkbox.setChecked(False)
                else:
                    checkbox.setChecked(bool(entry.get("default_checked", False)))
                chooser_layout.addWidget(checkbox)
                checkboxes.append((name, checkbox))
            buttons = QDialogButtonBox(
                QDialogButtonBox.StandardButton.Ok
                | QDialogButtonBox.StandardButton.Cancel
            )
            buttons.accepted.connect(chooser.accept)
            buttons.rejected.connect(chooser.reject)
            chooser_layout.addWidget(buttons)
            if chooser.exec() != QDialog.DialogCode.Accepted:
                return [], None
            selected_exports = [
                name
                for name, checkbox in checkboxes
                if name != "Device/app context only" and checkbox.isChecked()
            ]
            include_device_context = context_checkbox.isChecked()
            if "ADB/Bugreport.zip" in selected_exports:
                warning = QMessageBox.warning(
                    self,
                    "Sensitive bug report",
                    "An Android bug report may contain personal information, "
                    "including app and device activity. Continue with this "
                    "opt-in collection?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if warning != QMessageBox.StandardButton.Yes:
                    return [], None
            if "ADB/Bluetooth_Snoop.log" in selected_exports:
                warning = QMessageBox.warning(
                    self,
                    "Sensitive Bluetooth capture",
                    "A Bluetooth HCI snoop log may contain communications "
                    "metadata. Continue with this opt-in collection?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if warning != QMessageBox.StandardButton.Yes:
                    return [], None
        else:
            include_device_context = True

        proceed = QMessageBox.question(
            self,
            "Proceed with acquisition?",
            "Proceed with this read-only acquisition? No device settings will be changed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if proceed != QMessageBox.StandardButton.Yes:
            audit.record("ACQUISITION_DECLINED", device_id=device.device_id)
            return [], None

        password = None
        if platform_id == "ios":
            password, accepted = QInputDialog.getText(
                self,
                "Encrypted backup password",
                "Enter the existing iPhone backup password (never logged):",
                QLineEdit.EchoMode.Password,
            )
            if not accepted or not password:
                QMessageBox.information(
                    self,
                    "Acquisition Cancelled",
                    "An encrypted-backup password is required; no password was logged.",
                )
                return [], None

        download_parent_text = QFileDialog.getExistingDirectory(
            self,
            "Choose a folder for the acquired data",
            str(self.default_export_dir),
        )
        if not download_parent_text:
            QMessageBox.information(
                self,
                "Acquisition Cancelled",
                "No download folder was selected, so acquisition was not started.",
            )
            return [], None
        download_parent = Path(download_parent_text).expanduser().resolve()
        if not download_parent.is_dir() or case.root.resolve() in download_parent.parents or download_parent == case.root.resolve():
            QMessageBox.warning(
                self,
                "Invalid Download Folder",
                "Choose an existing download folder outside the active case folder.",
            )
            return [], None

        from tempfile import TemporaryDirectory

        try:
            audit.record(
                "ACQUISITION_CONFIRMED",
                platform=platform_id,
                profile=profile,
                device_id=device.device_id,
                model=device.model,
                os_version=device.os_version,
            )
            with TemporaryDirectory(prefix="wearable-live-", dir=str(case.root)) as staging:
                status.setCancelButton(None)
                status.setLabelText(
                    "Acquisition started with ADB..."
                    if platform_id == "android"
                    else "Acquisition started..."
                )
                status.show()
                QApplication.processEvents()
                from desktop.workers import LiveAcquisitionWorker

                worker = LiveAcquisitionWorker(
                    device,
                    staging,
                    audit,
                    password=password,
                    selected_exports=selected_exports,
                    include_device_context=include_device_context,
                    include_vendor_exports=include_vendor_exports,
                    profile=profile,
                    parent=self,
                )
                worker.finished.connect(status.close)
                worker.start()
                status.exec()
                worker.wait()
                if worker.error is not None:
                    raise worker.error
                result = worker.result
                if result is None:
                    raise RuntimeError("Acquisition stopped without a result.")
                status.setLabelText(
                    f"Download: saving evidence to {download_parent}..."
                )
                status.show()
                QApplication.processEvents()
                acquisition_id = str(
                    result.details.get("acquisition_id") or uuid.uuid4().hex[:12]
                )
                if result.details.get("acquisition_manifest"):
                    copied, download_dir = self._save_live_acquisition_files(
                        case,
                        list(result.files),
                        Path(staging),
                        download_parent,
                        acquisition_id,
                        audit,
                        audit_start,
                        result,
                        status,
                    )
                    result.details["download_directory"] = str(
                        download_dir.resolve()
                    )
                else:
                    copied = []
                    result.details["acquisition_id"] = acquisition_id
                    self._save_live_acquisition_audit(
                        case, audit, audit_start, acquisition_id
                    )
                    if result.files:
                        raise RuntimeError(
                            "Acquisition returned files without a provenance manifest; "
                            "the files were not accepted into the case."
                        )
                if password is not None:
                    password = ""
                status.close()
                return copied, result
        except (OSError, RuntimeError, ValueError) as error:
            status.close()
            if password is not None:
                password = ""
            message = (
                f"iPhone acquisition failed ({type(error).__name__}); "
                "the backup password was not logged."
                if platform_id == "ios"
                else str(error)
            )
            QMessageBox.critical(self, "Live Acquisition Failed", message)
            return [], None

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
            [path for path in intake_dir.rglob("*") if path.is_file()]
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
            integrity = {"result": "NOT_CHECKED", "checked": 0}
            if verification.valid:
                integrity = service.record_custody_action(
                    self.case_store.get_case(case_id),
                    "MANUAL_VERIFICATION",
                    valid=True,
                    entries_checked=verification.entries_checked,
                    head_hash=verification.head_hash,
                    verification_source="case_management",
                )
                verification = self.case_store.verify_chain(case_id)
            events = self.case_store.custody(case_id)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Verification failed", str(error))
            return

        activity = format_custody_activity(events)
        if verification.valid:
            message = (
                "Custody chain is valid.\n"
                f"Evidence hashes: {integrity['result']} "
                f"({integrity['checked']} file checks)."
            )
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
        message += (
            f"\n\nRecent activity (UTC):\n{activity}\n\n"
            "Evidence hashes are recalculated when tracked actions are logged. "
            "The local hash chain is not an external timestamp proof."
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
                atomic_write_text(html_path, analysis["html"])
                service.record_generated_artifact(
                    self.case_store.get_case(case_id),
                    html_path,
                    analysis["meta"],
                    action="REPORT_GENERATED",
                )
            opened = QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(html_path.resolve()))
            )
            service.record_custody_action(
                self.case_store.get_case(case_id),
                "REPORT_OPEN",
                report_format="HTML",
                path=str(html_path.resolve()),
                result="OPENED" if opened else "FAILED",
                scoped=bool(analysis.get("scope")),
            )
            if not opened:
                QMessageBox.warning(
                    self,
                    "Open HTML Report Failed",
                    "The report was recorded, but the system could not open it.",
                )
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
                pdf_bytes = service.build_pdf_for_analysis(analysis)
                atomic_write_bytes(pdf_path, pdf_bytes)
                service.record_generated_artifact(
                    self.case_store.get_case(case_id),
                    pdf_path,
                    analysis["meta"],
                    action="REPORT_GENERATED",
                )
            opened = QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(pdf_path.resolve()))
            )
            service.record_custody_action(
                self.case_store.get_case(case_id),
                "REPORT_OPEN",
                report_format="PDF",
                path=str(pdf_path.resolve()),
                result="OPENED" if opened else "FAILED",
                scoped=bool(analysis.get("scope")),
            )
            if not opened:
                QMessageBox.warning(
                    self,
                    "Open PDF Report Failed",
                    "The report was recorded, but the system could not open it.",
                )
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
                    service.record_custody_action(
                        case,
                        "REPORT_PDF_DOWNLOADED",
                        artifact_id=Path(dest).name,
                        artifact_sha256=export_hash,
                        path=str(Path(dest).resolve()),
                        bytes=export_size,
                        result="DOWNLOADED",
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
