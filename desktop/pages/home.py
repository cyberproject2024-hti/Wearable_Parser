from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from smartwatch_fw import VERSION
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw import service
from desktop.custody_log import format_custody_activity


class DeleteKeyTableWidget(QTableWidget):
    delete_pressed = Signal()

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Delete:
            self.delete_pressed.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class HomePage(QWidget):
    new_case_requested = Signal()
    open_case_requested = Signal(str)
    delete_case_requested = Signal(str)

    def __init__(self, case_store: CaseStore, user_data_path, parent=None):
        super().__init__(parent)
        self.case_store = case_store
        layout = QVBoxLayout(self)
        heading = QLabel(f"Wearable Parser <span style='font-size:12pt'>v{VERSION}</span>")
        heading.setObjectName("homeHeading")
        heading.setTextFormat(Qt.TextFormat.RichText)
        notice = QLabel("CASEWORK TOOL / AUTHORISED USE ONLY")
        notice.setObjectName("authorisedNotice")
        layout.addWidget(heading)
        layout.addWidget(notice)

        self.data_path = QLabel(str(user_data_path))
        layout.addWidget(self.data_path)
        retention_note = QLabel(
            "Analyzed case bundles are automatically deleted after 30 days. "
            "Delete permanently removes original evidence and custody records."
        )
        retention_note.setWordWrap(True)
        layout.addWidget(retention_note)
        actions = QHBoxLayout()
        self.new_case_button = QPushButton("New Case")
        self.new_case_button.setProperty("primary", True)
        self.open_case_button = QPushButton("Open Selected Cases")
        self.verify_custody_button = QPushButton("Verify Chain of Custody")
        actions.addWidget(self.new_case_button)
        actions.addWidget(self.open_case_button)
        actions.addWidget(self.verify_custody_button)
        layout.addLayout(actions)

        layout.addWidget(QLabel("Recent cases"))
        self.case_table = DeleteKeyTableWidget(0, 4)
        self.case_table.setHorizontalHeaderLabels(
            ["Case ID", "Wearable family", "Status", "Last updated"]
        )
        self.case_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.case_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.case_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.case_table)

        layout.addWidget(QLabel("Recent reports"))
        self.report_table = DeleteKeyTableWidget(0, 3)
        self.report_table.setHorizontalHeaderLabels(["Case ID", "Report", "Modified"])
        self.report_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.report_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.report_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.report_table)

        self.new_case_button.clicked.connect(self.new_case_requested)
        self.open_case_button.clicked.connect(self.open_selected_case)
        self.verify_custody_button.clicked.connect(self.verify_selected_custody)
        self.case_table.delete_pressed.connect(
            lambda: self.delete_selected_case(self.case_table)
        )
        self.report_table.delete_pressed.connect(
            lambda: self.delete_selected_case(self.report_table)
        )
        self.case_table.cellDoubleClicked.connect(
            lambda row, _column: self.open_case_requested.emit(
                self.case_table.item(row, 0).text()
            )
        )
        self.report_table.cellDoubleClicked.connect(
            lambda row, _column: self.open_case_requested.emit(
                self.report_table.item(row, 0).text()
            )
        )
        self.refresh()

    def set_context(self, case_store: CaseStore, user_data_path) -> None:
        self.case_store = case_store
        self.data_path.setText(str(user_data_path))
        self.refresh()

    def refresh(self) -> None:
        cases = self.case_store.list_all()
        self.case_table.setRowCount(len(cases))
        reports = []
        for row, case in enumerate(cases):
            values = (
                case["case_id"],
                case.get("family", ""),
                str(case.get("status", "NOT_ANALYSED")).replace("_", " "),
                datetime.fromtimestamp(case["updated_at"]).strftime("%Y-%m-%d %H:%M"),
            )
            for column, value in enumerate(values):
                self.case_table.setItem(row, column, QTableWidgetItem(value))
            for report in case.get("reports", []):
                reports.append((case["case_id"], report))
        reports.sort(key=lambda item: item[1]["modified_at"], reverse=True)
        reports = reports[:10]
        self.report_table.setRowCount(len(reports))
        for row, (case_id, report) in enumerate(reports):
            values = (
                case_id,
                report["name"],
                datetime.fromtimestamp(report["modified_at"]).strftime("%Y-%m-%d %H:%M"),
            )
            for column, value in enumerate(values):
                self.report_table.setItem(row, column, QTableWidgetItem(value))

    def open_selected_case(self) -> None:
        row = self.case_table.currentRow()
        if row >= 0 and self.case_table.item(row, 0) is not None:
            self.open_case_requested.emit(self.case_table.item(row, 0).text())

    def verify_selected_custody(self) -> None:
        row = self.case_table.currentRow()
        item = self.case_table.item(row, 0) if row >= 0 else None
        if item is None:
            QMessageBox.information(
                self, "Verify Chain of Custody", "Select a case first."
            )
            return

        case_id = item.text()
        try:
            verification = self.case_store.verify_chain(case_id)
            evidence_integrity = {"result": "NOT_CHECKED", "checked": 0}
            if verification.valid:
                evidence_integrity = service.record_custody_action(
                    self.case_store.get_case(case_id),
                    "MANUAL_VERIFICATION",
                    valid=True,
                    entries_checked=verification.entries_checked,
                    head_hash=verification.head_hash,
                    verification_source="homepage",
                )
                verification = self.case_store.verify_chain(case_id)
            events = self.case_store.custody(case_id)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Verification Failed", str(error))
            return

        if verification.valid:
            ledger_status = f"VALID ({verification.entries_checked} entries checked)"
            icon = QMessageBox.Icon.Information
        else:
            ledger_status = (
                f"FAILED at entry {verification.first_broken_sequence}: "
                f"{verification.reason}"
            )
            icon = QMessageBox.Icon.Warning
        activity = format_custody_activity(events)
        dialog = QMessageBox(
            icon,
            "Chain of Custody Verification",
            (
                f"Case: {case_id}\n"
                f"Custody ledger: {ledger_status}\n"
                f"Evidence hash check: {evidence_integrity['result']} "
                f"({evidence_integrity['checked']} file checks)\n\n"
                f"Recent activity (UTC):\n{activity}\n\n"
                "Evidence hashes are recalculated when these actions are logged. "
                "The local hash chain is not an external timestamp proof."
            ),
            parent=self,
        )
        dialog.setStandardButtons(QMessageBox.StandardButton.Ok)
        dialog.exec()

    def delete_selected_case(self, table: QTableWidget) -> None:
        row = table.currentRow()
        if row >= 0 and table.item(row, 0) is not None:
            self.delete_case_requested.emit(table.item(row, 0).text())
