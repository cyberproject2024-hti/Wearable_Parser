from __future__ import annotations

import os
from pathlib import Path
import logging
from typing import Any
from zoneinfo import available_timezones

import pandas as pd
from PySide6.QtCore import QSignalBlocker, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from desktop.workers import AnalysisWorker
from smartwatch_fw import Case, service
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.catalog import ACQUISITION_SUBTYPES, FAMILIES, INTERFACES
from smartwatch_fw.custody import (
    atomic_copy_file,
    atomic_write_bytes,
    atomic_write_text,
    sha256_file,
)

log = logging.getLogger(__name__)
class AddEvidenceDialog(QDialog):
    """Dialog allowing examiner to select evidence files/folders/zips and set metadata."""

    def __init__(
        self,
        default_timezone: str = "UTC",
        parent=None,
        case_metadata: dict[str, Any] | None = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Add Evidence")
        self.resize(650, 560)
        self._selected_files: list[Path] = []
        case_metadata = case_metadata or {}

        layout = QVBoxLayout(self)

        self.live_acquisition_opt_in = QCheckBox("Live Data Acquisition")
        self.live_acquisition_opt_in.setChecked(False)
        self.live_acquisition_opt_in.setVisible(False)
        self.live_acquisition_opt_in.setToolTip(
            "Off by default. When selected, the application will ask for authority, "
            "device choice, and confirmation before connecting."
        )
        layout.addWidget(self.live_acquisition_opt_in)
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
        layout.addWidget(self.live_connect_group)
        self.live_profile_scope = QLabel(
            "Supported live profiles: non-rooted Android and non-jailbroken iPhone. "
            "Android captures filtered device basics, known smartwatch companion-app "
            "package IDs, and any public export you select. It does not collect private "
            "app databases, messages, calls, notifications, accounts, or usage history."
        )
        self.live_profile_scope.setWordWrap(True)
        self.live_profile_scope.setVisible(False)
        layout.addWidget(self.live_profile_scope)
        self.live_acquisition_opt_in.toggled.connect(self.live_profile_scope.setVisible)

        # File intake section
        files_group = QGroupBox("Evidence Source Files (or Directory / ZIP)")
        files_layout = QVBoxLayout(files_group)

        btn_row = QHBoxLayout()
        self.add_files_btn = QPushButton("Select Files…")
        self.add_folder_btn = QPushButton("Select Folder…")
        self.add_zip_btn = QPushButton("Select ZIP Archive…")
        self.remove_btn = QPushButton("Remove Selected")
        self.clear_btn = QPushButton("Clear")
        btn_row.addWidget(self.add_files_btn)
        btn_row.addWidget(self.add_folder_btn)
        btn_row.addWidget(self.add_zip_btn)
        btn_row.addWidget(self.remove_btn)
        btn_row.addWidget(self.clear_btn)
        files_layout.addLayout(btn_row)

        self.file_list = QListWidget()
        self.file_list.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        files_layout.addWidget(self.file_list)

        self.summary_label = QLabel("No files selected.")
        files_layout.addWidget(self.summary_label)
        layout.addWidget(files_group)

        # Metadata form
        meta_group = QGroupBox("Forensic Intake Metadata")
        form = QFormLayout(meta_group)

        self.family = QComboBox()
        self.family.addItems(list(FAMILIES))
        family = case_metadata.get("family")
        if family and self.family.findText(str(family)) >= 0:
            self.family.setCurrentText(str(family))
        form.addRow("Wearable family", self.family)

        self.interface = QComboBox()
        for key, details in INTERFACES.items():
            self.interface.addItem(details[0], key)
        interface = case_metadata.get("interface")
        interface_index = self.interface.findData(interface)
        if interface_index >= 0:
            self.interface.setCurrentIndex(interface_index)
        form.addRow("Acquisition interface", self.interface)

        self.acquisition_detail = QComboBox()
        self.acquisition_detail_label = QLabel("Acquisition type")
        form.addRow(self.acquisition_detail_label, self.acquisition_detail)

        self.timezone = QComboBox()
        tz_list = sorted(available_timezones())
        self.timezone.addItems(tz_list)
        case_timezone = case_metadata.get("tz") or default_timezone
        if case_timezone in tz_list:
            self.timezone.setCurrentText(case_timezone)
        elif self.timezone.findText("UTC") >= 0:
            self.timezone.setCurrentText("UTC")
        form.addRow("Report timezone", self.timezone)

        self.context = QPlainTextEdit()
        self.context.setMaximumHeight(70)
        self.context.setPlaceholderText("Optional context for this evidence")
        self.context.setPlainText(
            str(case_metadata.get("context") or case_metadata.get("provenance_note") or "")
        )
        form.addRow("Context", self.context)

        layout.addWidget(meta_group)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Cancel | QDialogButtonBox.StandardButton.Ok
        )
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        # Connect signals
        self.add_files_btn.clicked.connect(self._select_files)
        self.add_folder_btn.clicked.connect(self._select_folder)
        self.add_zip_btn.clicked.connect(self._select_zip)
        self.remove_btn.clicked.connect(self._remove_selected)
        self.clear_btn.clicked.connect(self._clear_files)
        self.interface.currentIndexChanged.connect(self._update_acquisition_details)
        self._update_acquisition_details()
        acquisition_detail = case_metadata.get("acquisition_detail")
        if acquisition_detail:
            detail_index = self.acquisition_detail.findText(str(acquisition_detail))
            if detail_index >= 0:
                self.acquisition_detail.setCurrentIndex(detail_index)

    def _update_acquisition_details(self) -> None:
        interface = self.interface.currentData()
        self.acquisition_detail.clear()
        self.acquisition_detail.addItems(ACQUISITION_SUBTYPES.get(interface, []))
        is_live = interface == "live"
        self.live_acquisition_opt_in.setChecked(is_live)
        self.live_connect_group.setVisible(is_live)
        self.live_profile_scope.setVisible(is_live)
        self.acquisition_detail_label.setVisible(not is_live)
        self.acquisition_detail.setVisible(not is_live)

    def _select_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self, "Select Evidence Files", "", "All Files (*.*)"
        )
        if files:
            for file_path in files:
                self._add_path(Path(file_path))
            self._refresh_list()

    def _select_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Evidence Directory")
        if folder:
            p = Path(folder)
            for file_path in sorted(p.rglob("*")):
                if file_path.is_file():
                    self._add_path(file_path)
            self._refresh_list()

    def _select_zip(self) -> None:
        zip_file, _ = QFileDialog.getOpenFileName(
            self, "Select Evidence ZIP Archive", "", "ZIP Archives (*.zip);;All Files (*.*)"
        )
        if zip_file:
            self._add_path(Path(zip_file))
            self._refresh_list()

    def _add_path(self, path: Path) -> None:
        if path.is_file() and path not in self._selected_files:
            self._selected_files.append(path)

    def _remove_selected(self) -> None:
        selected_rows = sorted(
            [item.row() for item in self.file_list.selectedIndexes()], reverse=True
        )
        for row in selected_rows:
            if 0 <= row < len(self._selected_files):
                del self._selected_files[row]
        self._refresh_list()

    def _clear_files(self) -> None:
        self._selected_files.clear()
        self._refresh_list()

    def _refresh_list(self) -> None:
        self.file_list.clear()
        total_bytes = 0
        for path in self._selected_files:
            size = path.stat().st_size if path.exists() else 0
            total_bytes += size
            size_str = (
                f"{size / 1024 / 1024:.2f} MB"
                if size > 1024 * 1024
                else f"{size / 1024:.1f} KB"
            )
            item = QListWidgetItem(f"{path.name}  ({size_str}) — {path}")
            self.file_list.addItem(item)
        if self._selected_files:
            total_mb = total_bytes / 1024 / 1024
            self.summary_label.setText(
                f"{len(self._selected_files)} file(s) selected ({total_mb:.2f} MB total)"
            )
        else:
            self.summary_label.setText("No files selected.")

    def _validate_and_accept(self) -> None:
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
        if not self._selected_files and not self.live_acquisition_opt_in.isChecked():
            QMessageBox.warning(
                self,
                "No Evidence Files",
                "Please select at least one evidence file, directory, or ZIP archive.",
            )
            return
        self.accept()

    def files(self) -> list[Path]:
        return list(self._selected_files)

    def values(self) -> dict[str, Any]:
        return {
            "files": list(self._selected_files),
            "family": self.family.currentText(),
            "interface": self.interface.currentData(),
            "acquisition_detail": self.acquisition_detail.currentText(),
            "timezone": self.timezone.currentText(),
            "context": self.context.toPlainText().strip(),
            "live_data_acquisition": self.interface.currentData() == "live",
            "live_acquisition_profile": self.live_profile.currentData(),
        }


class ResultsViewerWidget(QWidget):
    """Displays findings, metrics summary, triage verdicts, and report actions."""

    open_html_requested = Signal(str)
    open_pdf_requested = Signal(str)
    export_pdf_requested = Signal(str)
    export_bundle_requested = Signal(str)
    analysis_ready = Signal(str)
    scope_applied = Signal(str, dict)
    scope_cleared = Signal(str)
    scope_options_toggled = Signal(str, bool, dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.case_id: str | None = None
        self.analysis_data: dict[str, Any] | None = None
        self.source_analysis_data: dict[str, Any] | None = None
        self.scoped_analysis_data: dict[str, Any] | None = None
        self._applying_scope = False

        layout = QVBoxLayout(self)

        # Findings & Metrics Summary Group
        self.summary_group = QGroupBox("Findings & Metrics Summary")
        summary_layout = QVBoxLayout(self.summary_group)

        # Overview row
        metrics_row = QHBoxLayout()
        self.total_samples_card = QLabel("<b>Total Samples:</b> 0")
        self.heart_rate_card = QLabel("<b>Heart Rate:</b> None")
        self.steps_card = QLabel("<b>Steps:</b> None")
        self.spo2_card = QLabel("<b>SpO2:</b> None")
        self.sleep_card = QLabel("<b>Sleep:</b> None")
        self.device_state_card = QLabel("<b>Device State:</b> None")

        for card in (
            self.total_samples_card,
            self.heart_rate_card,
            self.steps_card,
            self.spo2_card,
            self.sleep_card,
            self.device_state_card,
        ):
            metrics_row.addWidget(card)
        summary_layout.addLayout(metrics_row)

        # Verdict Section
        verdict_layout = QVBoxLayout()
        self.verdict_status = QLabel("<b>Status:</b> NOT ANALYSED")
        self.verdict_headline = QLabel()
        self.verdict_headline.setWordWrap(True)
        self.source_context_status = QLabel()
        verdict_layout.addWidget(self.verdict_status)
        verdict_layout.addWidget(self.verdict_headline)
        verdict_layout.addWidget(self.source_context_status)
        summary_layout.addLayout(verdict_layout)

        self.scope_options_widget = QWidget()
        scope_options_layout = QVBoxLayout(self.scope_options_widget)
        scope_options_layout.setContentsMargins(0, 0, 0, 0)
        self.scope_options_checkbox = QCheckBox(
            "Enable participant label and time-window filter"
        )
        self.scope_options_checkbox.setToolTip(
            "Optional: label the report and limit records to a selected time window."
        )
        scope_options_layout.addWidget(self.scope_options_checkbox)

        self.scope_group = QGroupBox("Participant and Date/Time Filter")
        self.scope_group.hide()
        scope_layout = QVBoxLayout(self.scope_group)
        scope_form = QFormLayout()
        self.participant_input = QLineEdit()
        self.participant_input.setPlaceholderText(
            "Enter participant ID (used as a report label)"
        )
        self.scope_start_date_combo = QComboBox()
        self.scope_end_date_combo = QComboBox()
        self.scope_start_time_combo = QComboBox()
        self.scope_end_time_combo = QComboBox()
        self.scope_start_manual_label = QLabel("Manual start time:")
        self.scope_start_manual_input = QLineEdit()
        self.scope_start_manual_input.setPlaceholderText("HH:MM:SS")
        self.scope_end_manual_label = QLabel("Manual end time:")
        self.scope_end_manual_input = QLineEdit()
        self.scope_end_manual_input.setPlaceholderText("HH:MM:SS")
        self.scope_start_manual_label.hide()
        self.scope_start_manual_input.hide()
        self.scope_end_manual_label.hide()
        self.scope_end_manual_input.hide()
        self.scope_timezone_label = QLabel("Times are entered in the report timezone.")
        scope_form.addRow("Participant ID (user supplied):", self.participant_input)
        scope_form.addRow("From date:", self.scope_start_date_combo)
        scope_form.addRow("To date:", self.scope_end_date_combo)
        scope_form.addRow("From time:", self.scope_start_time_combo)
        scope_form.addRow("To time:", self.scope_end_time_combo)
        scope_form.addRow(self.scope_start_manual_label, self.scope_start_manual_input)
        scope_form.addRow(self.scope_end_manual_label, self.scope_end_manual_input)
        scope_layout.addLayout(scope_form)
        scope_layout.addWidget(self.scope_timezone_label)

        scope_actions = QHBoxLayout()
        self.apply_scope_btn = QPushButton("Apply Filter & Open Artefact Triage")
        self.reset_scope_btn = QPushButton("Clear Filter")
        self.scope_status_label = QLabel(
            "Participant ID is user supplied; available dates/times come from the evidence."
        )
        self.apply_scope_btn.clicked.connect(self._apply_participant_scope)
        self.reset_scope_btn.clicked.connect(self._reset_participant_scope)
        self.scope_options_checkbox.toggled.connect(
            self._toggle_participant_scope_options
        )
        self.scope_start_date_combo.currentIndexChanged.connect(
            self._populate_timestamp_options
        )
        self.scope_end_date_combo.currentIndexChanged.connect(
            self._populate_timestamp_options
        )
        self.scope_start_time_combo.currentIndexChanged.connect(
            self._update_manual_time_inputs
        )
        self.scope_end_time_combo.currentIndexChanged.connect(
            self._update_manual_time_inputs
        )
        scope_actions.addWidget(self.apply_scope_btn)
        scope_actions.addWidget(self.reset_scope_btn)
        scope_actions.addWidget(self.scope_status_label, 1)
        scope_layout.addLayout(scope_actions)
        scope_options_layout.addWidget(self.scope_group)

        self.scope_records_group = QGroupBox("Records in the Selected Window")
        scope_records_layout = QVBoxLayout(self.scope_records_group)
        self.scope_table = QTableWidget(0, 6)
        self.scope_table.setHorizontalHeaderLabels(
            ["Timestamp", "Source Participant ID", "Metric", "Value", "Device", "Artifact"]
        )
        self.scope_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.scope_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.scope_table.horizontalHeader().setStretchLastSection(True)
        self.scope_table.setMinimumHeight(180)
        scope_records_layout.addWidget(self.scope_table)
        summary_layout.addWidget(self.scope_options_widget)

        # Determinations Table
        summary_layout.addWidget(QLabel("<b>Artifact Determinations & Triage:</b>"))
        self.determinations_table = QTableWidget(0, 5)
        self.determinations_table.setHorizontalHeaderLabels(
            ["Artifact", "Kind", "Triage Status", "Headline", "Conclusion logic"]
        )
        self.determinations_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.determinations_table.horizontalHeader().setStretchLastSection(True)
        self.determinations_table.setMaximumHeight(160)
        summary_layout.addWidget(self.determinations_table)

        layout.addWidget(self.summary_group)
        layout.addWidget(self.scope_records_group)

        # Report Actions Group
        self.reports_group = QGroupBox("Report & Export Actions")
        reports_layout = QHBoxLayout(self.reports_group)

        self.open_html_btn = QPushButton("Open HTML Report")
        self.open_pdf_btn = QPushButton("Open PDF Report")
        self.export_pdf_btn = QPushButton("Export PDF Report")
        self.export_bundle_btn = QPushButton("Export Verified Case Bundle (.zip)")

        self.open_html_btn.clicked.connect(self._on_open_html)
        self.open_pdf_btn.clicked.connect(self._on_open_pdf)
        self.export_pdf_btn.clicked.connect(self._on_export_pdf)
        self.export_bundle_btn.clicked.connect(self._on_export_bundle)

        reports_layout.addWidget(self.open_html_btn)
        reports_layout.addWidget(self.open_pdf_btn)
        reports_layout.addWidget(self.export_pdf_btn)
        reports_layout.addWidget(self.export_bundle_btn)

        layout.addWidget(self.reports_group)
        self.clear()

    def clear(self) -> None:
        self.case_id = None
        self.analysis_data = None
        self.source_analysis_data = None
        self.scoped_analysis_data = None
        self.total_samples_card.setText("<b>Total Samples:</b> 0")
        self.heart_rate_card.setText("<b>Heart Rate:</b> None")
        self.steps_card.setText("<b>Steps:</b> None")
        self.spo2_card.setText("<b>SpO2:</b> None")
        self.sleep_card.setText("<b>Sleep:</b> None")
        self.device_state_card.setText("<b>Device State:</b> None")
        self.verdict_status.setText("<b>Status:</b> NOT ANALYSED")
        self.verdict_headline.setText("No analysis loaded.")
        self.source_context_status.setText("Context dependent")
        self.source_context_status.setStyleSheet("color: #b00020; font-weight: bold;")
        self.participant_input.clear()
        self.participant_input.setEnabled(False)
        checkbox_blocker = QSignalBlocker(self.scope_options_checkbox)
        self.scope_options_checkbox.setChecked(False)
        self.scope_options_checkbox.setEnabled(False)
        self.scope_group.hide()
        del checkbox_blocker
        self.scope_start_date_combo.clear()
        self.scope_start_date_combo.setEnabled(False)
        self.scope_end_date_combo.clear()
        self.scope_end_date_combo.setEnabled(False)
        self.scope_start_time_combo.clear()
        self.scope_start_time_combo.setEnabled(False)
        self.scope_end_time_combo.clear()
        self.scope_end_time_combo.setEnabled(False)
        self.scope_start_manual_input.clear()
        self.scope_end_manual_input.clear()
        self.scope_start_manual_label.hide()
        self.scope_start_manual_input.hide()
        self.scope_end_manual_label.hide()
        self.scope_end_manual_input.hide()
        self.scope_timezone_label.setText("Times are entered in the report timezone.")
        self.scope_status_label.setText(
            "Participant ID is user supplied; available dates/times come from the evidence."
        )
        self.apply_scope_btn.setEnabled(False)
        self.reset_scope_btn.setEnabled(False)
        self.scope_table.setRowCount(0)
        self.determinations_table.setRowCount(0)
        self.open_html_btn.setEnabled(False)
        self.open_pdf_btn.setEnabled(False)
        self.export_pdf_btn.setEnabled(False)
        self.export_bundle_btn.setEnabled(False)

    def set_analysis(self, case_id: str, analysis: dict[str, Any] | None) -> None:
        self.case_id = case_id
        self.analysis_data = analysis
        if not self._applying_scope:
            self.source_analysis_data = analysis
            self.scoped_analysis_data = None

        if not analysis:
            self.clear()
            self.case_id = case_id
            return

        samples = analysis.get("samples")
        findings = analysis.get("findings")
        outcome = analysis.get("outcome", {})
        overall = outcome.get("overall", {})

        # Compute Metrics
        total_samples = len(samples) if samples is not None else 0
        self.total_samples_card.setText(f"<b>Total Samples:</b> {total_samples:,}")

        hr_count = 0
        steps_count = 0
        spo2_count = 0
        sleep_count = 0
        if samples is not None and not samples.empty and "metric" in samples.columns:
            hr_series = samples[samples.metric == "heart_rate"]
            hr_count = len(hr_series)
            step_series = samples[samples.metric.isin(["steps", "steps_daily"])]
            steps_count = len(step_series)
            spo2_count = int((samples.metric == "spo2").sum())
            sleep_series = samples[samples.metric.str.contains("sleep", case=False, na=False)]
            sleep_count = len(sleep_series)

        device_findings_count = 0
        if findings is not None and not findings.empty and "category" in findings.columns:
            device_findings = findings[
                findings.category.isin(
                    [
                        "device",
                        "battery",
                        "os",
                        "lead",
                        "network",
                        "string_lead",
                        "binwalk_signature",
                    ]
                )
                | findings.category.str.startswith("network_", na=False)
            ]
            device_findings_count = len(device_findings)
            if not sleep_count:
                sleep_f = findings[findings.category.str.contains("sleep", case=False, na=False)]
                sleep_count = len(sleep_f)

        self.heart_rate_card.setText(
            f"<b>Heart Rate:</b> {hr_count:,} samples" if hr_count else "<b>Heart Rate:</b> None"
        )
        self.steps_card.setText(
            f"<b>Steps:</b> {steps_count:,} samples" if steps_count else "<b>Steps:</b> None"
        )
        self.spo2_card.setText(
            f"<b>SpO2:</b> {spo2_count:,} samples" if spo2_count else "<b>SpO2:</b> None"
        )
        self.sleep_card.setText(
            f"<b>Sleep:</b> {sleep_count:,} records" if sleep_count else "<b>Sleep:</b> None"
        )
        self.device_state_card.setText(
            f"<b>Device State:</b> {device_findings_count} findings"
            if device_findings_count
            else "<b>Device State:</b> None"
        )

        # Triage Verdict
        status_text = overall.get("status", "UNKNOWN").replace("_", " ")
        self.verdict_status.setText(f"<b>Status:</b> {status_text}")
        headline_text = overall.get("headline", "")
        detail_text = overall.get("detail", "")
        full_verdict = f"{headline_text}\n{detail_text}".strip()
        self.verdict_headline.setText(full_verdict or "No verdict details.")

        source_detail_categories = {
            "architecture",
            "string_version_string",
            "string_url",
            "signature",
            "app_manifest",
            "app_component",
        }
        source_details_present = (
            findings is not None
            and not findings.empty
            and "category" in findings.columns
            and findings.category.isin(source_detail_categories).any()
        )
        if source_details_present:
            self.source_context_status.setText(
                "Device/application source details present; review conclusion logic."
            )
            self.source_context_status.setStyleSheet(
                "color: #245c36; font-weight: bold;"
            )
        else:
            self.source_context_status.setText("Context dependent")
            self.source_context_status.setStyleSheet(
                "color: #b00020; font-weight: bold;"
            )

        # Determinations Table
        determinations = outcome.get("determinations", [])
        self.determinations_table.setRowCount(len(determinations))
        for row, det in enumerate(determinations):
            values = (
                str(det.get("artifact", "")),
                str(det.get("kind", "")),
                str(det.get("status", "")).replace("_", " "),
                str(det.get("headline", "")),
            )
            for col, val in enumerate(values):
                self.determinations_table.setItem(row, col, QTableWidgetItem(val))
            logic_button = QPushButton("Conclusion logic")
            logic_button.clicked.connect(
                lambda _checked=False, determination=det: self._show_conclusion_logic(
                    determination
                )
            )
            self.determinations_table.setCellWidget(row, 4, logic_button)

        # Enable report actions
        self.open_html_btn.setEnabled(True)
        self.open_pdf_btn.setEnabled(True)
        self.export_pdf_btn.setEnabled(True)
        self.export_bundle_btn.setEnabled(True)
        if not self._applying_scope:
            self._configure_participant_scope(analysis)
        self.analysis_ready.emit(case_id)

    def _configure_participant_scope(self, analysis: dict[str, Any]) -> None:
        samples = analysis.get("samples")
        timezone = analysis.get("timezone", "UTC")
        checkbox_blocker = QSignalBlocker(self.scope_options_checkbox)
        self.scope_options_checkbox.setChecked(False)
        del checkbox_blocker
        self.scope_group.hide()
        blocker = QSignalBlocker(self.participant_input)
        self.participant_input.clear()
        del blocker
        self.scope_timezone_label.setText(
            f"Available dates/times use {timezone} and include all timestamped evidence; "
            "selected endpoints are inclusive. Choose Enter manually... to enter a custom time."
        )
        has_samples = isinstance(samples, pd.DataFrame) and not samples.empty
        self.participant_input.setEnabled(has_samples)
        self.scope_start_date_combo.setEnabled(has_samples)
        self.scope_end_date_combo.setEnabled(has_samples)
        self.scope_start_time_combo.setEnabled(has_samples)
        self.scope_end_time_combo.setEnabled(has_samples)
        self.apply_scope_btn.setEnabled(has_samples)
        self.reset_scope_btn.setEnabled(False)
        self.scope_options_checkbox.setEnabled(has_samples)

        self.scope_status_label.setText(
            "Participant ID is user supplied and is not matched against the evidence."
        )
        self._refresh_scope_dates()
        self.scope_records_group.setTitle("Timestamped Records")
        self._populate_scope_table(analysis)

    def _toggle_participant_scope_options(self, enabled: bool) -> None:
        self.scope_group.setVisible(enabled)
        if not enabled and self.scoped_analysis_data is not None:
            self._reset_participant_scope()
        if self.case_id:
            self.scope_options_toggled.emit(
                self.case_id,
                enabled,
                {
                    "checked": enabled,
                    "filter_applied": self.scoped_analysis_data is not None,
                    "participant_label": self.participant_input.text().strip(),
                    "start_date": self.scope_start_date_combo.currentText(),
                    "end_date": self.scope_end_date_combo.currentText(),
                    "start_time": (
                        self.scope_start_manual_input.text().strip()
                        if self.scope_start_time_combo.currentData() == "__manual__"
                        else self.scope_start_time_combo.currentText()
                    ),
                    "end_time": (
                        self.scope_end_manual_input.text().strip()
                        if self.scope_end_time_combo.currentData() == "__manual__"
                        else self.scope_end_time_combo.currentText()
                    ),
                },
            )

    def _apply_participant_scope(self) -> None:
        if not self.scope_options_checkbox.isChecked():
            return
        if not self.source_analysis_data or not self.case_id:
            return
        try:
            start_date = self.scope_start_date_combo.currentText()
            end_date = self.scope_end_date_combo.currentText()
            start_time = self._selected_scope_time(
                self.scope_start_time_combo,
                self.scope_start_manual_input,
                "start",
            )
            end_time = self._selected_scope_time(
                self.scope_end_time_combo,
                self.scope_end_manual_input,
                "end",
            )
            if not start_date or not end_date:
                raise ValueError("Select an available start and end date.")
            scoped = service.build_participant_window_analysis(
                self.source_analysis_data,
                self.participant_input.text(),
                f"{start_date} {start_time}",
                f"{end_date} {end_time}",
            )
        except (KeyError, ValueError) as error:
            QMessageBox.warning(self, "Participant Filter", str(error))
            return

        self._applying_scope = True
        try:
            self.set_analysis(self.case_id, scoped)
        finally:
            self._applying_scope = False
        self.scoped_analysis_data = scoped
        self.scope_records_group.setTitle("Records in the Selected Window")
        self._populate_scope_table(scoped)
        self.reset_scope_btn.setEnabled(True)
        self.scope_status_label.setText(
            f"User-supplied participant ID {scoped['scope']['participant_id']}: "
            f"{len(scoped['samples']):,} record(s) in the selected time window."
        )
        self.scope_applied.emit(self.case_id, scoped)

    def _available_scope_rows(self) -> pd.DataFrame:
        analysis = self.source_analysis_data
        if not analysis:
            return pd.DataFrame(columns=["ts", "_scope_local_ts"])
        samples = analysis.get("samples")
        if not isinstance(samples, pd.DataFrame) or "ts" not in samples.columns:
            return pd.DataFrame(columns=["ts", "_scope_local_ts"])

        rows = samples.copy()
        rows["_scope_local_ts"] = pd.to_datetime(
            rows["ts"], utc=True, errors="coerce"
        ).dt.tz_convert(analysis.get("timezone", "UTC"))
        rows = rows.dropna(subset=["_scope_local_ts"])
        return rows

    def _refresh_scope_dates(self) -> None:
        rows = self._available_scope_rows()
        dates = (
            rows["_scope_local_ts"]
            .dt.strftime("%Y-%m-%d")
            .drop_duplicates()
            .sort_values()
            .tolist()
            if not rows.empty
            else []
        )
        previous_start = self.scope_start_date_combo.currentText()
        previous_end = self.scope_end_date_combo.currentText()
        start_blocker = QSignalBlocker(self.scope_start_date_combo)
        end_blocker = QSignalBlocker(self.scope_end_date_combo)
        for combo in (self.scope_start_date_combo, self.scope_end_date_combo):
            combo.clear()
            combo.addItems(dates)
        if previous_start in dates:
            self.scope_start_date_combo.setCurrentText(previous_start)
        elif dates:
            self.scope_start_date_combo.setCurrentIndex(0)
        if previous_end in dates:
            self.scope_end_date_combo.setCurrentText(previous_end)
        elif dates:
            self.scope_end_date_combo.setCurrentIndex(len(dates) - 1)
        del start_blocker
        del end_blocker
        self._populate_timestamp_options()
        if dates:
            self.scope_status_label.setText(
                f"{len(dates)} date(s) available from evidence; participant ID is a user-supplied label."
            )
        else:
            self.scope_status_label.setText(
                "No timestamped records are available in the analyzed evidence. "
                "Participant ID is a user-supplied label."
            )

    def _populate_timestamp_options(self, _index: int = -1) -> None:
        rows = self._available_scope_rows()

        def times_for(date: str) -> list[str]:
            if not date or rows.empty:
                return []
            timestamps = rows.loc[
                rows["_scope_local_ts"].dt.strftime("%Y-%m-%d") == date,
                "_scope_local_ts",
            ].sort_values().drop_duplicates()
            return list(
                dict.fromkeys(timestamp.strftime("%H:%M:%S") for timestamp in timestamps)
            )

        for combo, date, is_start in (
            (
                self.scope_start_time_combo,
                self.scope_start_date_combo.currentText(),
                True,
            ),
            (
                self.scope_end_time_combo,
                self.scope_end_date_combo.currentText(),
                False,
            ),
        ):
            available_times = times_for(date)
            blocker = QSignalBlocker(combo)
            combo.clear()
            for value in available_times:
                combo.addItem(value, value)
            combo.addItem("Enter manually...", "__manual__")
            del blocker
            if available_times:
                combo.setCurrentIndex(0 if is_start else len(available_times) - 1)
        self._update_manual_time_inputs()

    def _update_manual_time_inputs(self, _index: int = -1) -> None:
        show_start = self.scope_start_time_combo.currentData() == "__manual__"
        show_end = self.scope_end_time_combo.currentData() == "__manual__"
        self.scope_start_manual_label.setVisible(show_start)
        self.scope_start_manual_input.setVisible(show_start)
        self.scope_end_manual_label.setVisible(show_end)
        self.scope_end_manual_input.setVisible(show_end)

    @staticmethod
    def _selected_scope_time(combo: QComboBox, manual_input: QLineEdit, label: str) -> str:
        if combo.currentData() == "__manual__":
            value = manual_input.text().strip()
            if not value:
                raise ValueError(f"Enter a manual {label} time.")
            return value
        value = combo.currentData()
        if not value:
            raise ValueError(f"Select an available {label} time.")
        return str(value)

    def _populate_scope_table(self, analysis: dict[str, Any]) -> None:
        samples = analysis["samples"].sort_values("ts", kind="stable")
        display_limit = 5000
        shown = samples.head(display_limit)
        self.scope_table.setRowCount(len(shown))
        timezone = analysis.get("timezone", "UTC")
        for row, (_, sample) in enumerate(shown.iterrows()):
            timestamp = pd.Timestamp(sample["ts"]).tz_convert(timezone)
            source_participant_id = sample.get("participant_id", "")
            if pd.isna(source_participant_id):
                source_participant_id = ""
            values = (
                timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                source_participant_id,
                sample.get("metric", ""),
                sample.get("value", ""),
                sample.get("device", ""),
                sample.get("artifact", ""),
            )
            for column, value in enumerate(values):
                self.scope_table.setItem(
                    row, column, QTableWidgetItem(str(value))
                )
        total = len(samples)
        suffix = (
            f" Showing first {display_limit:,}."
            if total > display_limit
            else ""
        )
        self.scope_status_label.setText(
            (
                f"Participant {analysis['scope']['participant_id']}: "
                f"{total:,} record(s) in the selected window.{suffix}"
                if analysis.get("scope")
                else f"{total:,} timestamped record(s) available for triage.{suffix}"
            )
        )

    def _reset_participant_scope(self) -> None:
        if self.source_analysis_data is None or self.case_id is None:
            return
        self.set_analysis(self.case_id, self.source_analysis_data)
        self.scoped_analysis_data = None
        self.scope_cleared.emit(self.case_id)

    def analysis_for_report(self, case_id: str) -> dict[str, Any] | None:
        if self.case_id != case_id:
            return None
        return self.scoped_analysis_data or self.source_analysis_data

    def _show_conclusion_logic(self, determination: dict[str, Any]) -> None:
        sections = (
            ("Basis", "why"),
            ("Cannot conclude", "cannot_conclude"),
            ("Next steps", "next_steps"),
        )
        lines = [f"Artifact: {determination.get('artifact', 'unknown')}"]
        for heading, key in sections:
            items = determination.get(key, [])
            if items:
                lines.extend(["", f"{heading}:"])
                lines.extend(f"- {item}" for item in items)
        QMessageBox.information(
            self,
            "Conclusion logic",
            "\n".join(lines),
        )

    def _on_open_html(self) -> None:
        if self.case_id:
            self.open_html_requested.emit(self.case_id)

    def _on_open_pdf(self) -> None:
        if self.case_id:
            self.open_pdf_requested.emit(self.case_id)

    def _on_export_pdf(self) -> None:
        if self.case_id:
            self.export_pdf_requested.emit(self.case_id)

    def _on_export_bundle(self) -> None:
        if self.case_id:
            self.export_bundle_requested.emit(self.case_id)


class AnalysisPage(QWidget):
    """Dedicated Forensic Analysis and Results Page."""

    case_updated = Signal(str)

    def __init__(self, case_store: CaseStore, timezone: str = "UTC", parent=None):
        super().__init__(parent)
        self.case_store = case_store
        self.timezone = timezone
        self.active_worker: AnalysisWorker | None = None
        self._current_case_id: str | None = None

        layout = QVBoxLayout(self)

        # Header controls
        controls = QHBoxLayout()
        self.add_evidence_btn = QPushButton("Add Evidence")
        self.run_analysis_btn = QPushButton("Run Forensic Analysis")
        self.refresh_btn = QPushButton("Refresh")

        controls.addWidget(self.add_evidence_btn)
        controls.addWidget(self.run_analysis_btn)
        controls.addWidget(self.refresh_btn)
        layout.addLayout(controls)

        # Progress Section
        self.progress_group = QGroupBox("Analysis Progress & Status")
        progress_layout = QVBoxLayout(self.progress_group)
        self.status_label = QLabel("Ready.")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.cancel_btn = QPushButton("Cancel Analysis")
        self.cancel_btn.setEnabled(False)

        progress_bar_row = QHBoxLayout()
        progress_bar_row.addWidget(self.progress_bar, 1)
        progress_bar_row.addWidget(self.cancel_btn)

        progress_layout.addWidget(self.status_label)
        progress_layout.addLayout(progress_bar_row)
        layout.addWidget(self.progress_group)
        self.integrity_label = QLabel("Integrity status: not checked")
        layout.addWidget(self.integrity_label)

        # Results Viewer
        self.results_viewer = ResultsViewerWidget()
        layout.addWidget(self.results_viewer)

        # Connect actions
        self.add_evidence_btn.clicked.connect(self.add_evidence)
        self.run_analysis_btn.clicked.connect(self.run_analysis)
        self.refresh_btn.clicked.connect(self.refresh)
        self.cancel_btn.clicked.connect(self.cancel_analysis)

        self.results_viewer.open_html_requested.connect(self.open_html_report)
        self.results_viewer.open_pdf_requested.connect(self.open_pdf_report)
        self.results_viewer.export_pdf_requested.connect(self.export_pdf_report)
        self.results_viewer.export_bundle_requested.connect(self.export_verified_case_bundle)
        self.results_viewer.scope_options_toggled.connect(
            self._record_scope_options_toggled
        )
        self.results_viewer.scope_applied.connect(self._record_scope_applied)
        self.results_viewer.scope_cleared.connect(self._record_scope_cleared)

    def _record_scope_options_toggled(
        self, case_id: str, checked: bool, details: dict
    ) -> None:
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

    def _record_scope_applied(self, case_id: str, analysis: dict) -> None:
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

    def _record_scope_cleared(self, case_id: str) -> None:
        try:
            service.record_custody_action(
                self.case_store.get_case(case_id),
                "TRIAGE_WINDOW_CLEARED",
            )
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, "Custody Log Failed", str(error))

    def set_case_store(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self.refresh()

    def set_timezone(self, timezone: str) -> None:
        self.timezone = timezone

    def load_case(self, case_id: str) -> None:
        self._current_case_id = case_id
        try:
            analysis = service.load_analysis(
                case_id, self.case_store.root, self.timezone
            )
            self.results_viewer.set_analysis(case_id, analysis)
            last_status = analysis.get("meta", {}).get(
                "custody_summary", {}
            ).get("integrity_status", "NOT RECORDED")
            self.integrity_label.setText(f"Last analysis integrity: {last_status}")
            self.status_label.setText(f"Loaded case {case_id}")
        except Exception:
            # Case might not be analysed yet
            self.results_viewer.clear()
            self.results_viewer.case_id = case_id
            self.integrity_label.setText("Integrity status: not checked")
            self.status_label.setText(f"Case {case_id} loaded (not analysed yet).")

    def refresh(self) -> None:
        if self._current_case_id:
            self.load_case(self._current_case_id)

    def add_evidence(self) -> None:
        if not self._current_case_id:
            QMessageBox.information(
                self, "Add Evidence", "Please select or open a case first."
            )
            return

        try:
            case_info = self.case_store.case_info(self._current_case_id)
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
            case = self.case_store.get_case(self._current_case_id)
            intake_dir = case.root / "intake"
            intake_dir.mkdir(exist_ok=True)

            copied_files: list[Path] = []
            for src in files:
                dest = intake_dir / src.name
                if src.resolve() != dest.resolve():
                    atomic_copy_file(src, dest)
                case.add_evidence(dest, surface=values["interface"])
                copied_files.append(dest)

            case.log(
                "intake",
                family=values["family"],
                interface=values["interface"],
                acquisition_detail=values["acquisition_detail"],
                context=values["context"],
                timezone=values["timezone"],
            )

            self.timezone = values["timezone"]
            QMessageBox.information(
                self,
                "Evidence Added",
                f"Successfully registered {len(copied_files)} evidence file(s).",
            )
            self.case_updated.emit(self._current_case_id)
        except Exception as error:
            QMessageBox.critical(self, "Add Evidence Failed", str(error))

    def run_analysis(self) -> None:
        if not self._current_case_id:
            QMessageBox.information(
                self, "Run Forensic Analysis", "Please select or open a case first."
            )
            return

        case_info = self.case_store.case_info(self._current_case_id)
        case = self.case_store.get_case(self._current_case_id)
        intake_dir = case.root / "intake"
        files = [p for p in intake_dir.iterdir() if p.is_file()] if intake_dir.exists() else []

        if not files:
            QMessageBox.warning(
                self,
                "No Evidence",
                "This case does not have any evidence files in intake. Please use 'Add Evidence' first.",
            )
            return

        family = case_info.get("family") or "Fitbit / Google Pixel Watch"
        interface = case_info.get("interface") or "cloud"
        tz = case_info.get("tz") or self.timezone

        self._set_running_state(True)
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
        self.active_worker.progress.connect(self._on_progress)
        self.active_worker.finished.connect(self._on_analysis_finished)
        self.active_worker.failed.connect(self._on_analysis_failed)
        self.active_worker.cancelled.connect(self._on_analysis_cancelled)
        self.active_worker.start()

    def cancel_analysis(self) -> None:
        if self.active_worker and self.active_worker.isRunning():
            self.status_label.setText("Requesting analysis cancellation…")
            self.active_worker.cancel()

    def _on_progress(self, stage: str, message: str, percent: int) -> None:
        if percent >= 0:
            self.progress_bar.setValue(percent)
        self.status_label.setText(f"[{stage.upper()}] {message}")

    def _on_analysis_finished(self, analysis: dict[str, Any]) -> None:
        self._set_running_state(False)
        self.progress_bar.setValue(100)
        integrity = analysis.get("meta", {}).get("custody_summary", {}).get(
            "integrity_status", "UNAVAILABLE"
        )
        self.integrity_label.setText(f"Integrity status: {integrity}")
        case_id = analysis.get("meta", {}).get("case_id") or self._current_case_id
        self._current_case_id = case_id
        self.status_label.setText("Analysis execution complete.")
        self.results_viewer.set_analysis(case_id, analysis)
        if case_id:
            self.case_updated.emit(case_id)

    def _on_analysis_failed(self, error: str) -> None:
        self._set_running_state(False)
        if any(
            marker in error.lower()
            for marker in ("verification failed", "mismatch", "invalid custody ledger")
        ):
            self.integrity_label.setText("Integrity status: FAILED — analysis refused")
        self.status_label.setText(f"Analysis failed: {error}")
        QMessageBox.critical(self, "Analysis Execution Failed", error)

    def _on_analysis_cancelled(self) -> None:
        self._set_running_state(False)
        self.status_label.setText("Analysis cancelled by examiner.")

    def _set_running_state(self, running: bool) -> None:
        self.add_evidence_btn.setEnabled(not running)
        self.run_analysis_btn.setEnabled(not running)
        self.refresh_btn.setEnabled(not running)
        self.cancel_btn.setEnabled(running)

    def _analysis_for_report(self, case_id: str) -> dict[str, Any]:
        analysis = self.results_viewer.analysis_for_report(case_id)
        if analysis is not None:
            return analysis
        return service.load_analysis(
            case_id, self.case_store.root, self.timezone
        )

    def open_html_report(self, case_id: str) -> None:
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
                self, "Export PDF Report", f"{case_id}_report.pdf", "PDF Documents (*.pdf)"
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
                    self, "PDF Exported", f"Report saved to:\n{dest}"
                )
        except Exception as error:
            QMessageBox.critical(self, "Export PDF Failed", str(error))

    def export_verified_case_bundle(self, case_id: str) -> None:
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
                    return

            dest, _ = QFileDialog.getSaveFileName(
                self,
                "Export Verified Case Bundle",
                f"{case_id}_verified.zip",
                "ZIP archives (*.zip)",
            )
            if not dest:
                return

            self.case_store.bundle_to_path(case_id, dest)
            verification_note = (
                "Cryptographic custody chain verified."
                if verified
                else "WARNING: Custody chain could not be verified."
            )
            QMessageBox.information(
                self,
                "Bundle Export Complete",
                f"Case bundle exported successfully to:\n{dest}\n\n{verification_note}",
            )
        except Exception as error:
            QMessageBox.critical(self, "Export Bundle Failed", str(error))

