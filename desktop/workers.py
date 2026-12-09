from __future__ import annotations

from pathlib import Path
from typing import Callable, Sequence

from PySide6.QtCore import QThread, Signal

from smartwatch_fw import AnalysisCancelled, Case, service


class AnalysisWorker(QThread):
    """Background worker for non-blocking forensic analysis execution."""

    progress = Signal(str, str, int)  # stage, message, percent (0-100 or -1)
    finished = Signal(dict)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(
        self,
        case: Case,
        files: Sequence[str | Path],
        family: str,
        interface: str,
        timezone: str = "UTC",
        cases_dir: str | Path | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self.case = case
        self.files = [Path(f) for f in files]
        self.family = family
        self.interface = interface
        self.timezone = timezone
        self.cases_dir = Path(cases_dir) if cases_dir else case.root.parent
        self._is_cancelled = False
        self._processed_files = 0

    def cancel(self) -> None:
        """Signal cooperative cancellation to worker and underlying engines."""
        self._is_cancelled = True
        self.requestInterruption()

    def should_cancel(self) -> bool:
        """Check whether cancellation has been requested."""
        return self._is_cancelled or self.isInterruptionRequested()

    def report_progress(self, stage: str, message: str, percent: int = -1) -> None:
        """Emit a progress update signal."""
        self.progress.emit(str(stage), str(message), int(percent))

    def _handle_analyzer_progress(self, *args) -> None:
        if self.should_cancel():
            raise AnalysisCancelled("Analysis cancelled by user")
        if len(args) == 3:
            stage, message, percent = args
        elif len(args) == 2:
            stage, message = args
            percent = -1
        elif len(args) == 1:
            stage = "analysis"
            message = str(args[0])
            total_files = max(len(self.files), 1)
            self._processed_files += 1
            percent = min(int((self._processed_files / total_files) * 80) + 10, 85)
        else:
            stage = "analysis"
            message = ""
            percent = -1
        self.report_progress(stage, message, percent)

    def run(self) -> None:
        try:
            self._processed_files = 0
            self.report_progress("initialization", "Starting forensic analysis...", 5)
            if self.should_cancel():
                self.cancelled.emit()
                return

            meta = service.run_analysis(
                self.case,
                self.files,
                self.family,
                self.interface,
                self.timezone,
                progress=self._handle_analyzer_progress,
                should_cancel=self.should_cancel,
            )

            if self.should_cancel():
                self.cancelled.emit()
                return

            self.report_progress("reporting", "Compiling profile and report...", 90)
            analysis = service.load_analysis(
                self.case.id, self.cases_dir, self.timezone
            )
            self.report_progress("complete", "Analysis complete.", 100)
            self.finished.emit(analysis)
        except AnalysisCancelled:
            self.cancelled.emit()
        except Exception as error:
            self.failed.emit(str(error))


class DemoAnalysisWorker(QThread):
    """Background worker for 1-click Fitbit demo case preparation and analysis."""

    progress = Signal(str, str, int)  # stage, message, percent
    finished = Signal(dict)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(
        self,
        cases_dir: str | Path,
        demo_dir: str | Path,
        timezone: str = "UTC",
        parent=None,
    ):
        super().__init__(parent)
        self.cases_dir = Path(cases_dir)
        self.demo_dir = Path(demo_dir)
        self.timezone = timezone
        self._is_cancelled = False

    def cancel(self) -> None:
        """Signal cooperative cancellation."""
        self._is_cancelled = True
        self.requestInterruption()

    def should_cancel(self) -> bool:
        """Check whether cancellation has been requested."""
        return self._is_cancelled or self.isInterruptionRequested()

    def report_progress(self, stage: str, message: str, percent: int = -1) -> None:
        """Emit a progress update signal."""
        self.progress.emit(str(stage), str(message), int(percent))

    def run(self) -> None:
        try:
            self.report_progress("demo_intake", "Locating demo data...", 5)
            if self.should_cancel():
                self.cancelled.emit()
                return

            if not self.demo_dir.exists():
                raise FileNotFoundError(
                    f"Demo data directory not found: {self.demo_dir}"
                )

            self.report_progress(
                "demo_intake", "Filtering single participant demo data...", 15
            )
            case, participant_id, files, _, _ = service.prepare_demo_case(
                self.cases_dir, self.demo_dir
            )

            if self.should_cancel():
                self.cancelled.emit()
                return

            self.report_progress(
                "analysis", f"Analysing participant {participant_id} data...", 30
            )

            def on_progress(*args):
                if self.should_cancel():
                    raise AnalysisCancelled("Analysis cancelled by user")
                msg = str(args[0]) if args else "Analysing..."
                self.report_progress("analysis", msg, 50)

            meta = service.run_analysis(
                case,
                files,
                "Fitbit / Google Pixel Watch",
                "cloud",
                self.timezone,
                progress=on_progress,
                should_cancel=self.should_cancel,
            )

            if self.should_cancel():
                self.cancelled.emit()
                return

            self.report_progress(
                "reporting", "Finalizing report and case storage...", 90
            )
            analysis = service.load_analysis(
                case.id, self.cases_dir, self.timezone
            )
            self.report_progress("complete", "Fitbit demo analysis complete.", 100)
            self.finished.emit(analysis)
        except AnalysisCancelled:
            self.cancelled.emit()
        except Exception as error:
            self.failed.emit(str(error))

