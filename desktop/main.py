"""Launch the offline native Windows desktop application."""
from __future__ import annotations

import dataclasses
import sys
import time
import traceback
from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from desktop.app_paths import AppPaths
from desktop.logging_setup import configure_logging
from desktop.main_window import MainWindow
from desktop.theme import apply_theme
from smartwatch_fw.settings import AppSettings


class SmokeTestFailure(RuntimeError):
    pass


def _option_value(args: list[str], name: str) -> str | None:
    for index, arg in enumerate(args):
        if arg == name and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1]
    return None


def _wait_for_worker(app: QApplication, page, timeout_s: float = 600) -> str:
    """Block (while pumping Qt events) until the page's worker reaches a terminal state."""
    worker = page.active_worker
    outcome: dict[str, str] = {}
    loop = QEventLoop()
    worker.finished.connect(lambda *_: (outcome.setdefault("r", "finished"), loop.quit()))
    worker.failed.connect(lambda e: (outcome.setdefault("r", f"failed: {e}"), loop.quit()))
    worker.cancelled.connect(lambda: (outcome.setdefault("r", "cancelled"), loop.quit()))
    QTimer.singleShot(int(timeout_s * 1000), loop.quit)
    if not worker.isFinished():
        loop.exec()
    worker.wait(5000)
    app.processEvents()
    if "r" not in outcome and "completed" in page.status_label.text().lower():
        outcome["r"] = "finished"  # worker completed before we subscribed
    return outcome.get("r", f"timeout ({page.status_label.text()})")


def run_smoke_test(app: QApplication, paths: AppPaths, settings: AppSettings) -> int:
    """End-to-end validation of the packaged app through the real Case Management UI.

    Exercises: evidence ingestion, background (QThread) forensic analysis, the
    1-click demo, cryptographic custody verification, PDF report generation and
    verified bundle export. Results are written to <logs>/smoke_test.log.
    """
    import desktop.pages.case_management as cm
    from desktop.pages.analysis_page import find_demo_dir

    log_path = paths.logs / "smoke_test.log"
    log_path.write_text("", encoding="utf-8")

    def log(message: str) -> None:
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(message + "\n")
        try:
            print(message)
        except Exception:
            pass

    def check(condition: bool, message: str) -> None:
        log(("  PASS  " if condition else "  FAIL  ") + message)
        if not condition:
            raise SmokeTestFailure(message)

    # Non-interactive stand-ins for modal dialogs / external viewers
    dialogs: list[str] = []
    opened: list[str] = []

    class _MessageBox(cm.QMessageBox):
        @staticmethod
        def information(_parent, title, text, *a, **k):
            dialogs.append(f"info: {title}: {text}")
            return cm.QMessageBox.StandardButton.Ok

        @staticmethod
        def warning(_parent, title, text, *a, **k):
            dialogs.append(f"warning: {title}: {text}")
            return cm.QMessageBox.StandardButton.No

        @staticmethod
        def critical(_parent, title, text, *a, **k):
            dialogs.append(f"critical: {title}: {text}")
            return cm.QMessageBox.StandardButton.Ok

    class _DesktopServices:
        @staticmethod
        def openUrl(url):
            opened.append(url.toLocalFile())
            return True

    save_targets: list[Path] = []

    class _FileDialog:
        @staticmethod
        def getSaveFileName(*_a, **_k):
            return str(save_targets.pop(0)), ""

    cm.QMessageBox = _MessageBox
    cm.QDesktopServices = _DesktopServices
    cm.QFileDialog = _FileDialog

    def verify_reports(page, case_id: str, label: str) -> None:
        check(page.verify_case(case_id), f"[{label}] custody chain verifies (SHA-256 hash chain)")
        page.open_pdf_report(case_id)
        pdf = page.case_store.case_path(case_id) / "report.pdf"
        check(pdf.exists(), f"[{label}] PDF report generated: {pdf}")
        head = pdf.read_bytes()[:5] if pdf.exists() else b""
        size = pdf.stat().st_size if pdf.exists() else 0
        check(head == b"%PDF-" and size > 1000, f"[{label}] PDF is valid ({size:,} bytes)")
        page.open_html_report(case_id)
        check(any(p.endswith("report.html") for p in opened), f"[{label}] HTML report opened")
        bundle = paths.temporary / f"{case_id}_bundle.zip"
        save_targets.append(bundle)
        page.export_verified_case_bundle(case_id)
        check(bundle.exists(), f"[{label}] verified case bundle exported ({bundle.stat().st_size if bundle.exists() else 0:,} bytes)")

    try:
        log(f"WearableParser smoke test  frozen={getattr(sys, 'frozen', False)}")
        log(f"Case store: {paths.cases}")
        demo_dir = find_demo_dir()
        log(f"Demo data:  {demo_dir}")
        check(demo_dir.is_dir(), "bundled demo data located")

        window = MainWindow(settings, paths)
        page = window.case_page

        # ---- Test case 1: examiner evidence -> background analysis ----------
        evidence_file = demo_dir / "heart_rate.csv"
        case_id = f"SMOKE-EVIDENCE-{time.strftime('%Y%m%d-%H%M%S')}"
        window.case_store.create_case(case_id, "smoke-test", "automated verification")
        window.refresh_cases()
        window.open_case(case_id)
        check(page.selected_case_id() == case_id, "[evidence] case created and opened")

        class _EvidenceDialog:
            def __init__(self, *a, **k):
                pass

            def exec(self):
                return cm.QDialog.DialogCode.Accepted

            def values(self):
                return {
                    "files": [evidence_file],
                    "family": "Fitbit / Google Pixel Watch",
                    "interface": "device",
                    "timezone": "UTC",
                    "provenance_note": "smoke-test evidence intake",
                }

        cm.AddEvidenceDialog = _EvidenceDialog
        page.add_evidence_to_selected_case()
        check(page.evidence_table.rowCount() >= 1, "[evidence] evidence registered with SHA-256")

        page.run_analysis_on_selected_case()
        check(page.active_worker is not None, "[evidence] background analysis worker started")
        result = _wait_for_worker(app, page)
        check(result == "finished", f"[evidence] background analysis finished ({result})")
        log(f"        status: {page.status_label.text()}")
        verify_reports(page, case_id, "evidence")

        # ---- Test case 2: 1-click Fitbit demo -------------------------------
        page.run_fitbit_demo()
        check(page.active_worker is not None, "[demo] demo worker started")
        result = _wait_for_worker(app, page)
        check(result == "finished", f"[demo] demo analysis finished ({result})")
        demo_case = page.selected_case_id()
        check(bool(demo_case) and demo_case != case_id, f"[demo] demo case created: {demo_case}")
        log(f"        verdict: {page.results_viewer.verdict_status.text()}")
        verify_reports(page, demo_case, "demo")

        window.close()
        log("SMOKE TEST COMPLETE: all checks passed.")
        return 0
    except SmokeTestFailure:
        for line in dialogs:
            log(f"        dialog -> {line}")
        log("SMOKE TEST FAILED")
        return 1
    except Exception:
        log(traceback.format_exc())
        for line in dialogs:
            log(f"        dialog -> {line}")
        log("SMOKE TEST CRASHED")
        return 2


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv)
    settings = AppSettings.load()
    data_dir = _option_value(args, "--data-dir")
    if data_dir:
        # Isolated storage (e.g. for verification runs); never persisted to settings.json
        settings = dataclasses.replace(
            settings, data_dir=str(Path(data_dir).resolve()), log_dir="", temp_dir=""
        )
    paths = AppPaths.from_settings(settings)
    paths.ensure_directories()
    configure_logging(settings, paths.logs)

    application = QApplication(args)
    application.setApplicationName("Wearable Parser")
    application.setOrganizationName("Wearable Parser")
    application.setWindowIcon(QIcon(str(paths.resources() / "assets" / "hti-logo.png")))
    apply_theme(application, settings.appearance)

    if "--smoke-test" in args:
        return run_smoke_test(application, paths, settings)

    window = MainWindow(settings, paths)
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
