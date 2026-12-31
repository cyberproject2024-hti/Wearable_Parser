from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from desktop.app_paths import AppPaths
from desktop.logging_setup import configure_logging
from desktop.pages.analysis_page import AnalysisPage
from desktop.pages.case_management import CaseManagementPage, NewCaseDialog
from desktop.pages.home import HomePage
from desktop.pages.settings_page import SettingsPage
from desktop.theme import apply_theme
from smartwatch_fw import VERSION
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.settings import AppSettings


class MainWindow(QMainWindow):
    def __init__(self, settings: AppSettings, paths: AppPaths | None = None, parent=None):
        super().__init__(parent)
        self.settings = settings
        self.paths = paths or AppPaths.from_settings(settings)
        self.paths.ensure_directories()
        self.logger = configure_logging(settings, self.paths.logs)
        self.case_store = CaseStore(self.paths.cases)
        self.setWindowTitle(f"Wearable Parser v{VERSION}")
        self.setWindowIcon(
            QIcon(str(self.paths.resources() / "assets" / "hti-logo.png"))
        )
        self.resize(1180, 780)

        root = QWidget()
        layout = QVBoxLayout(root)
        header = QVBoxLayout()
        title = QLabel(f"Wearable Parser  ·  v{VERSION}")
        title.setObjectName("appTitle")
        notice = QLabel("CASEWORK TOOL / AUTHORISED USE ONLY")
        notice.setObjectName("authorisedNotice")
        header.addWidget(title)
        header.addWidget(notice)
        layout.addLayout(header)

        content = QHBoxLayout()
        self.navigation = QListWidget()
        self.navigation.addItems(["Home", "Case Management", "Settings"])
        self.navigation.setMaximumWidth(220)
        self.pages = QStackedWidget()
        self.home_page = HomePage(
            self.case_store, self.paths.user_data, self.pages
        )
        self.case_page = CaseManagementPage(
            self.case_store, self.pages, timezone=settings.timezone
        )
        self.case_page.set_default_export_dir(self.paths.exports)
        self.case_page.set_temporary_dir(self.paths.temporary)
        self.settings_page = SettingsPage(settings, self.paths, self.pages)
        self.pages.addWidget(self.home_page)
        self.pages.addWidget(self.case_page)
        self.pages.addWidget(self.settings_page)
        content.addWidget(self.navigation)
        content.addWidget(self.pages, 1)
        layout.addLayout(content, 1)
        self.setCentralWidget(root)
        self.navigation.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.navigation.setCurrentRow(0)
        self.home_page.new_case_requested.connect(self.create_case)
        self.home_page.open_case_requested.connect(self.open_case)
        self.case_page.new_case_requested.connect(self.create_case)
        self.case_page.case_opened.connect(self.open_case)
        self.case_page.home_requested.connect(
            lambda: (self.refresh_cases(), self.navigation.setCurrentRow(0))
        )
        self.settings_page.settings_saved.connect(self.apply_settings)
        apply_theme(QApplication.instance(), settings.appearance)
        self.home_page.delete_case_requested.connect(self.delete_case)
        self.retention_timer = QTimer(self)
        self.retention_timer.setInterval(24 * 60 * 60 * 1000)
        self.retention_timer.timeout.connect(self.purge_expired_cases)
        self.retention_timer.start()
        self.purge_expired_cases()
        self.statusBar().showMessage("Local case storage ready.")

    def create_case(self) -> None:
        dialog = NewCaseDialog(self.settings.examiner_name, self)
        if dialog.exec() != NewCaseDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        try:
            case = self.case_store.create_case(
                values["case_id"] or None,
                values["examiner"] or self.settings.examiner_name or "unspecified",
                values["authority"] or "unspecified",
            )
            case.log(
                "intake",
                family=values["family"],
                interface=values["interface"],
                acquisition_detail=values.get("acquisition_detail", ""),
                context=values.get("context", values.get("provenance_note", "")),
                timezone=self.settings.timezone,
                live_acquisition_profile=values.get("live_acquisition_profile", ""),
            )
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Case not created", str(error))
            return
        self.refresh_cases()
        self.open_case(case.id)
        if values.get("interface") == "live" and values.get(
            "live_acquisition_profile"
        ):
            self.case_page.acquire_live_for_case(
                case.id, values["live_acquisition_profile"]
            )
        self.logger.info("Created case record")

    def open_case(self, case_id: str) -> None:
        self.navigation.setCurrentRow(1)
        for row in range(self.case_page.case_table.rowCount()):
            item = self.case_page.case_table.item(row, 0)
            if item is not None and item.text() == case_id:
                self.case_page.case_table.selectRow(row)
                self.case_page.show_selected_case()
                self.case_page.tabs.setCurrentIndex(1)
                break
        self.statusBar().showMessage(f"Case open: {case_id}")

    def refresh_cases(self) -> None:
        self.home_page.refresh()
        self.case_page.refresh()

    def purge_expired_cases(self) -> None:
        try:
            expired = self.case_store.purge_expired()
        except OSError as error:
            self.logger.exception("Automatic case retention cleanup failed")
            QMessageBox.warning(self, "Case cleanup failed", str(error))
            return
        if expired:
            self.logger.info("Automatically removed %d expired case bundles", len(expired))
            self.refresh_cases()

    def delete_case(self, case_id: str) -> None:
        answer = QMessageBox.question(
            self,
            "Delete case bundle",
            (
                f"Permanently delete case {case_id} and all of its contents, "
                "including original evidence and custody records?"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.case_store.delete_case(case_id)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Case deletion failed", str(error))
            return
        self.refresh_cases()
        self.navigation.setCurrentRow(0)
        self.statusBar().showMessage(f"Case bundle deleted: {case_id}")

    def apply_settings(self, settings: AppSettings) -> None:
        paths = AppPaths.from_settings(settings)
        try:
            paths.ensure_directories()
            logger = configure_logging(settings, paths.logs)
        except OSError as error:
            QMessageBox.critical(self, "Settings applied with errors", str(error))
            return
        self.settings = settings
        self.paths = paths
        self.logger = logger
        self.case_store = CaseStore(paths.cases)
        self.home_page.set_context(self.case_store, paths.user_data)
        self.case_page.set_case_store(self.case_store)
        self.case_page.set_default_export_dir(paths.exports)
        self.case_page.set_temporary_dir(paths.temporary)
        self.purge_expired_cases()
        self.case_page.set_timezone(settings.timezone)
        self.settings_page.set_context(settings, paths)
        apply_theme(QApplication.instance(), settings.appearance)
        self.statusBar().showMessage("Settings saved and applied.")
        self.logger.info("Application settings updated")

    def closeEvent(self, event) -> None:
        if self.settings.clear_temp_on_exit:
            try:
                self.paths.clear_temporary_files()
            except (OSError, ValueError) as error:
                QMessageBox.warning(
                    self,
                    "Temporary folder was not cleared",
                    str(error),
                )
        event.accept()
