"""Native Qt light and dark application themes."""

LIGHT_THEME = """
QWidget { background: #ffffff; color: #17212d; }
QMainWindow { background: #ffffff; }
QListWidget { border: 0; background: #f1f4f8; padding: 8px; }
QListWidget::item { padding: 10px 12px; margin: 2px 0; }
QListWidget::item:selected { background: #1f3a5f; color: #ffffff; }
QPushButton { padding: 7px 12px; border: 1px solid #8794a5; border-radius: 3px; }
QPushButton[primary="true"] { background: #1f3a5f; color: #ffffff; }
QLineEdit, QComboBox, QPlainTextEdit, QTableWidget { border: 1px solid #aeb8c5; padding: 4px; }
QHeaderView::section { background: #e8edf3; padding: 6px; border: 0; }
"""

DARK_THEME = """
QWidget { background: #202832; color: #edf2f7; }
QMainWindow { background: #202832; }
QListWidget { border: 0; background: #151b22; padding: 8px; }
QListWidget::item { padding: 10px 12px; margin: 2px 0; }
QListWidget::item:selected { background: #42658f; color: #ffffff; }
QPushButton { padding: 7px 12px; border: 1px solid #64748b; border-radius: 3px; }
QPushButton[primary="true"] { background: #42658f; color: #ffffff; }
QLineEdit, QComboBox, QPlainTextEdit, QTableWidget { border: 1px solid #596575; padding: 4px; }
QHeaderView::section { background: #303b48; padding: 6px; border: 0; }
"""


def apply_theme(application, appearance: str) -> None:
    application.setStyle("Fusion")
    application.setStyleSheet(
        DARK_THEME if appearance.casefold() == "dark" else LIGHT_THEME
    )
