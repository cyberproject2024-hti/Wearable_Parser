from __future__ import annotations

from pathlib import Path
from threading import Event
from typing import Sequence

from PySide6.QtCore import QThread, Signal

from smartwatch_fw import AnalysisCancelled, Case, service
from live_acquisition.audit import AcquisitionAuditLog
from live_acquisition.models import AcquisitionResult, DeviceInfo


class DeviceDiscoveryWorker(QThread):
    """Wait for an authorized device while keeping the desktop responsive."""

    def __init__(
        self,
        platform: str,
        audit: AcquisitionAuditLog,
        *,
        poll_interval: float = 2.0,
        parent=None,
    ):
        super().__init__(parent)
        self.platform = platform
        self.audit = audit
        self.poll_interval = poll_interval
        self.devices: list[DeviceInfo] = []
        self.error: Exception | None = None
        self._cancel_requested = Event()

    @property
    def cancelled(self) -> bool:
        return self._cancel_requested.is_set()

    def cancel(self) -> None:
        self._cancel_requested.set()

    def run(self) -> None:
        try:
            from live_acquisition.service import discover_devices

            while not self._cancel_requested.is_set():
                self.devices = discover_devices(self.platform, self.audit)
                if self.devices:
                    return
                self._cancel_requested.wait(self.poll_interval)
        except Exception as error:
            self.error = error


class LiveAcquisitionWorker(QThread):
    """Run a confirmed device acquisition without blocking the desktop UI."""

    def __init__(
        self,
        device: DeviceInfo,
        destination: str | Path,
        audit: AcquisitionAuditLog,
        *,
        password: str | None = None,
        selected_exports: Sequence[str] = (),
        include_device_context: bool = True,
        include_vendor_exports: bool = False,
        profile: str,
        parent=None,
    ):
        super().__init__(parent)
        self.device = device
        self.destination = Path(destination)
        self.audit = audit
        self.password = password
        self.selected_exports = tuple(selected_exports)
        self.include_device_context = include_device_context
        self.include_vendor_exports = include_vendor_exports
        self.profile = profile
        self.result: AcquisitionResult | None = None
        self.error: Exception | None = None

    def run(self) -> None:
        try:
            from live_acquisition.service import acquire_device

            self.result = acquire_device(
                self.device,
                self.destination,
                self.audit,
                password=self.password,
                selected_exports=self.selected_exports,
                include_device_context=self.include_device_context,
                include_vendor_exports=self.include_vendor_exports,
                profile=self.profile,
            )
        except Exception as error:
            self.error = error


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

