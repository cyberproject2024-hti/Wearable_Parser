from __future__ import annotations

from zoneinfo import available_timezones

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from desktop.app_paths import AppPaths
from desktop.theme import apply_theme
from smartwatch_fw.settings import AppSettings


class SettingsPage(QWidget):
    settings_saved = Signal(object)

    def __init__(self, settings: AppSettings, paths: AppPaths, parent=None):
        super().__init__(parent)
        self.settings = settings
        self.paths = paths
        form = QFormLayout()
        self.data_dir = self._path_field(settings.data_dir, form, "User data folder")
        self.export_dir = self._path_field(
            settings.default_export_dir, form, "Default export folder"
        )
        self.timezone = QComboBox()
        self.timezone.addItems(sorted(available_timezones()))
        if self.timezone.findText(settings.timezone) < 0:
            self.timezone.addItem(settings.timezone)
        self.timezone.setCurrentText(settings.timezone)
        form.addRow("Report time zone", self.timezone)

        self.appearance = QComboBox()
        self.appearance.addItems(["Light", "Dark"])
        self.appearance.setCurrentText(settings.appearance.title())
        self.appearance.currentTextChanged.connect(self.preview_appearance)
        form.addRow("Appearance", self.appearance)

        self.log_level = QComboBox()
        self.log_level.addItems(["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"])
        self.log_level.setCurrentText(settings.log_level.upper())
        self.log_level.setToolTip(
            "Controls diagnostic detail: DEBUG is most detailed; CRITICAL is least."
        )
        form.addRow("Logging level", self.log_level)
        self.log_dir = self._path_field(settings.log_dir, form, "Log folder")
        self.log_dir.setPlaceholderText("Default: <user data folder>\\logs")
        self.log_dir.setToolTip(
            "Folder for diagnostic logs used to troubleshoot application issues. "
            "Evidence contents are not written to these logs."
        )
        self.log_retention = QSpinBox()
        self.log_retention.setRange(0, 3650)
        self.log_retention.setValue(settings.log_retention_days)
        self.log_retention.setToolTip(
            "Retain this many daily log archives. 0 keeps all rotated archives."
        )
        form.addRow("Log retention (days)", self.log_retention)
        self.temp_dir = self._path_field(settings.temp_dir, form, "Temporary folder")
        self.temp_dir.setPlaceholderText("Default: <user data folder>\\tmp")
        self.temp_dir.setToolTip(
            "Temporary working files and staged exports are placed here."
        )
        self.clear_temp_on_exit = QCheckBox("Clear temporary files on exit")
        self.clear_temp_on_exit.setChecked(settings.clear_temp_on_exit)
        self.clear_temp_on_exit.setToolTip(
            "Delete the contents of the temporary folder when the application closes."
        )
        form.addRow("", self.clear_temp_on_exit)
        self.examiner_name = QLineEdit(settings.examiner_name)
        form.addRow("Default examiner name", self.examiner_name)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        actions = QHBoxLayout()
        self.clear_now_button = QPushButton("Clear temporary files now")
        self.save_button = QPushButton("Save Settings")
        self.save_button.setProperty("primary", True)
        actions.addWidget(self.clear_now_button)
        actions.addStretch(1)
        actions.addWidget(self.save_button)
        layout.addLayout(actions)
        self.settings_note = QLabel(
            "Your preferences are saved on this computer and restored next time you open the app."
        )
        self.settings_note.setToolTip(f"Settings file: {self.paths.settings_file}")
        layout.addWidget(self.settings_note)
        self.clear_now_button.clicked.connect(self.clear_temporary_files)
        self.save_button.clicked.connect(self.save_settings)

    @staticmethod
    def preview_appearance(appearance: str) -> None:
        application = QApplication.instance()
        if application is not None:
            apply_theme(application, appearance)

    @staticmethod
    def _path_field(value: str, form: QFormLayout, label: str) -> QLineEdit:
        field = QLineEdit(value)
        browse = QPushButton("Browse…")
        row = QHBoxLayout()
        row.addWidget(field)
        row.addWidget(browse)
        form.addRow(label, row)
        browse.clicked.connect(
            lambda: SettingsPage._browse_for_directory(field, label)
        )
        return field

    @staticmethod
    def _browse_for_directory(field: QLineEdit, title: str) -> None:
        directory = QFileDialog.getExistingDirectory(
            None, title, field.text() or ""
        )
        if directory:
            field.setText(directory)

    def set_context(self, settings: AppSettings, paths: AppPaths) -> None:
        self.settings = settings
        self.paths = paths

    def clear_temporary_files(self) -> None:
        answer = QMessageBox.question(
            self,
            "Clear temporary files",
            "Delete files and folders inside the configured temporary folder?",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            paths = AppPaths.from_settings(self._settings_from_fields())
        except ValueError as error:
            QMessageBox.critical(self, "Cannot clear temporary folder", str(error))
            return
        try:
            paths.clear_temporary_files()
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Cannot clear temporary folder", str(error))
            return
        QMessageBox.information(self, "Temporary files", "Temporary folder cleared.")

    def _settings_from_fields(self) -> AppSettings:
        if not self.data_dir.text().strip():
            raise ValueError("User data folder cannot be empty.")
        if not self.export_dir.text().strip():
            raise ValueError("Default export folder cannot be empty.")
        return AppSettings(
            data_dir=self.data_dir.text().strip(),
            default_export_dir=self.export_dir.text().strip(),
            timezone=self.timezone.currentText(),
            appearance=self.appearance.currentText().casefold(),
            log_level=self.log_level.currentText(),
            log_dir=self.log_dir.text().strip(),
            log_retention_days=self.log_retention.value(),
            temp_dir=self.temp_dir.text().strip(),
            clear_temp_on_exit=self.clear_temp_on_exit.isChecked(),
            examiner_name=self.examiner_name.text().strip(),
        )

    def save_settings(self) -> None:
        try:
            settings = self._settings_from_fields()
        except ValueError as error:
            QMessageBox.warning(self, "Invalid settings", str(error))
            return
        try:
            paths = AppPaths.from_settings(settings)
            paths.ensure_directories()
            self.paths.copy_cases_to(paths)
            settings.save(self.paths.settings_file)
        except (OSError, ValueError) as error:
            QMessageBox.critical(self, "Settings not saved", str(error))
            return
        self.settings_saved.emit(settings)
        QMessageBox.information(self, "Settings saved", "Settings saved locally.")
