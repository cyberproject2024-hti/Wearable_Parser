# Wearable Parser desktop migration: Phase 0 audit

> Historical snapshot from the migration period. Streamlit references below
> describe the former web application; the current product is desktop-only and
> no longer includes that entry point or dependency.

Audit date: 2026-11-12  
Scope: baseline verification and characterization only. No forensic-engine
source files or the Streamlit application were changed.

## Baseline verified

- `app.py`: 242 lines; Streamlit UI and analysis orchestration.
- `smartwatch_fw/`: 14 Python modules.
- `tests/`: 5 test modules.
- `demo_data/`: two CSV files, 49,894,004 bytes total (about 50 MB).
- Python: 3.14.6 (64-bit Windows).
- Installed baseline packages: pandas 3.1.0, NumPy 2.5.4, Matplotlib 3.11.2,
  ReportLab 5.1.0, pytest 9.2.0, Streamlit 1.66.1.
- `pytest -q tests`: **63 passed, 2 skipped**, one pandas deprecation warning.
  The skipped tests report `7z missing` and `binwalk missing`.
- PySide6, PyInstaller, and pytest-qt are not installed in the current
  environment. `tzdata` is installed, and this Python environment resolves
  `ZoneInfo("Asia/Kolkata")`; this does not establish frozen-Windows behavior.
- Nine pre-existing case directories were found under `swf_data/cases/`; none
  contains `case.json`.

## Findings F1–F14

| Finding | Phase 0 result |
|---|---|
| F1 — report model contract | **Verified.** `report.build_report_model` is called by the Streamlit results page and by the HTML/PDF renderers. The dashboard renders the returned sections; the shared insights result supplies `report_figures` and cached PNGs. The desktop should reuse this contract rather than invent GUI analysis panels. |
| F2 — orchestration in `app.py` | **Verified.** `run_analysis` runs `Analyzer`, builds metadata/insights/HTML/PDF, saves the case and writes a custody event. Demo preparation, uploads, and results reconstruction are also in the Streamlit module. |
| F3 — storage behavior | **Verified.** `store.DATA_DIR` is based on `SWF_DATA_DIR` or the relative path `swf_data`; `CASES` is fixed at import. `bundle()` constructs an in-memory ZIP. `Case` keeps examiner/authority on the instance, while persisted metadata omits those fields; no `case.json` is written. IDs are used directly as case-directory names. Existing saved files use the legacy `meta.json`/CSV/JSON/HTML layout. |
| F4 — network-capable diagnostics | **Verified.** `smartwatch_fw/explain.py` imports `urllib.request`; `diagnose()` can call `_llm()` when `SWF_LLM_EXPLAIN=1`, and `_llm()` posts to the Anthropic API when a key is set. The default-off flag does not make the core statically offline. |
| F5 — external tools | **Verified.** `engines.py` resolves tools with `shutil.which` and launches subprocesses with timeouts and `stdin=DEVNULL`. Bluetooth ingestion independently resolves `tshark`. There is no shared resolver or Windows `CREATE_NO_WINDOW` handling. `engines.available()` does not list `tshark`. |
| F6 — time zones | **Verified with a limit.** The app defaults to `Asia/Kolkata` and hard-codes four choices; insights use `ZoneInfo`. `tzdata` is absent from `requirements.txt` as a direct dependency. The current Python install resolves `Asia/Kolkata`, but frozen packaging has not been tested. |
| F7 — Matplotlib figures | **Verified with a limit.** `insights.py` sets the global backend to Agg at import and uses `matplotlib.pyplot` in figure builders; PNG rendering closes figures. The report renderer consumes cached PNGs. Selected-time-zone labels, units, gaps, and empty-chart behavior need the full graph-by-graph audit during the graph phase; the current code does not expose a Qt Figure accessor. |
| F8 — caps, progress, cancellation | **Verified.** CSV parsing uses `nrows=3_000_000`; SQLite ingestion uses `LIMIT 1000000`; neither cap emits a truncation note. `Analyzer.progress` is called at file identification, not within CSV chunks. There is no `should_cancel` API. |
| F9 — existing workflows | **Verified.** The UI retains the family/interface intake guide, provenance note, prior cases, HTML/PDF/bundle downloads, single-participant Fitbit demo, and explicit refusal/diagnostic paths. The catalog contains 22 families and 4 interfaces. |
| F10 — file identification | **Verified.** Uploads accept multiple files without an extension whitelist. Detection is by content through `engines.sniff`; FIT is identified but not decoded and is reported as proprietary/undecoded. |
| F11 — report preview constraints | **Verified.** The current app offers report downloads, not a native Qt preview. No QtPdf or browser-free desktop preview implementation exists in this project. |
| F12 — SQLite paths | **Verified as a risk; edge cases untested.** SQLite URI strings are built directly in `ingest.py` and `engines.py`; drive/space/`#`/`%`/non-ASCII path behavior has not been characterized. |
| F13 — dependency/build support | **Verified locally, compatibility unresolved.** Requirements contain six unpinned entries (Streamlit, pandas, NumPy, Matplotlib, ReportLab, pytest). PySide6/PyInstaller are absent, so their Python 3.14 support and frozen hooks cannot be certified from this environment. |
| F14 — logging and custody | **Verified.** No Python application logging is configured in `app.py` or `smartwatch_fw/`. The hash-chained custody log is a separate `Case` feature. |

## Characterization snapshot

Created from the unchanged engine with `scripts/create_characterization_snapshot.py`.
The fixed synthetic fixtures use timestamps beginning 2026-01-01. Snapshot
outputs omit generated case IDs and report-generation timestamps; timestamps
that are part of the evidence samples remain unchanged.

| Scenario | Status | Samples | Findings | Report figures | PDF pages |
|---|---:|---:|---:|---|---:|
| Fitbit single-participant demo | HUMAN_METRICS_AVAILABLE | 45,300 | 0 | report_daily_steps, report_step_timeline | 2 |
| Heart rate only | HUMAN_METRICS_AVAILABLE | 7,200 | 0 | report_hr_timeline, report_daily_hr, report_hourly_hr | 2 |
| Steps only | HUMAN_METRICS_AVAILABLE | 7,200 | 0 | report_daily_steps, report_step_timeline | 2 |
| Heart rate and steps | HUMAN_METRICS_AVAILABLE | 14,400 | 0 | report_hr_timeline, report_daily_hr, report_hourly_hr, report_daily_steps, report_step_timeline | 3 |

Each scenario directory contains `samples.csv.gz`, `findings.csv`,
`outcome.json`, `report_model.json`, CSV exports for report tables, and the
PDF page count is recorded in `tests/characterization/baseline/manifest.json`.
The PDF itself is not retained; the requested snapshot stores its page count.

## Phase 0 limitations and unresolved checks

- No desktop application or PySide6/PyInstaller build was attempted.
- Windows frozen execution, network-disabled packaged execution, folder-with-
  spaces/non-ASCII path tests, and clean-machine checks remain unverified.
- The two baseline tests requiring 7-Zip and binwalk remain skipped.
- Figure requirements need the planned detailed audit and tests; Phase 0 only
  verified the current backend/accessor architecture.

At the Phase 0 gate the forensic parser, normalizer, analyzer, and report
engine had not been modified. Phase 1 proceeded after the user decision gate.

## Phase 1 addendum

The user approved a single-run case layout, detection-only external tools,
removal of LLM commentary, exclusion of demo data from the distribution, and
the newest build Python with verified package support. The FIT-decoder choice
was to add one; that result-changing feature is deferred to its own gate and
was not implemented as part of this compatibility-preserving phase.

The current upstream package metadata was checked on 2026-11-12:

- [PySide6 on PyPI](https://pypi.org/project/PySide6/) 6.12.0 requires Python
  `>=3.10,<3.16`; its Windows Essentials and Addons packages publish
  `cp310-abi3-win_amd64` wheels.
- [PyInstaller on PyPI](https://pypi.org/project/pyinstaller/) 6.22.3 requires
  Python `>=3.8,<3.16`.
- [pyinstaller-hooks-contrib on PyPI](https://pypi.org/project/pyinstaller-hooks-contrib/)
  2026.10 requires Python `>=3.8`.

Python **3.14.6** is therefore the selected build target, subject to a clean
environment install/build check in the packaging phase. PySide6 and PyInstaller
were not installed in this worktree; wheel metadata is not a substitute for a
frozen-app test.

The compatibility layer now includes `CaseStore`, JSON `AppSettings`, and a
shared bundled-folder/PATH tool resolver. The Streamlit storage API remains as
a shim, while analysis orchestration, demo preparation, upload persistence,
and results reconstruction are in `smartwatch_fw/service.py`. New cases
persist examiner/reference in `case.json`; legacy case directories remain
readable. Path-based ZIP export is available without removing the Streamlit
bytes API.

Changes to engine-adjacent APIs are limited to compatibility hooks: the
existing mappings, timestamp rules, plausibility checks, status decisions,
and report contents for uncapped input were preserved. Over-limit CSV and
SQLite inputs now receive explicit truncation notes; cancellation is
cooperative between stages and terminates an active external tool. Figures
are built as `Figure` objects with an explicit Agg canvas for the unchanged PNG
report path; no import-time backend selection or `pyplot` remains. SQLite
read-only URIs now use `Path.as_uri()`. The optional LLM network path was
removed from the shared diagnostics module.

The original snapshot was regenerated from the modified code and **all 28
files matched byte-for-byte**, including the serialized report tables, outcome,
sample CSVs, figure lists, and PDF page counts. The full suite now reports
**79 passed, 2 skipped** (the same missing-tool skips), with the same pandas
deprecation warning. The Fitbit demo was also run through the extracted service:
45,300 samples, `HUMAN_METRICS_AVAILABLE`, custody verification passed. A
Streamlit smoke test returned HTTP 200 from its health endpoint; the test
server was stopped afterward.

### Remaining after Phase 1

- The native desktop UI, worker-thread UX, graph screens, QtPdf preview, and
  PyInstaller build are not implemented or validated yet.
- No Qt/PyInstaller clean install or Windows frozen `.exe` was built.
- FIT decoding remains unchanged pending selection and validation of a
  specific decoder; existing FIT files still report
  `PROPRIETARY_UNDECODED`.
- The baseline skips for absent 7-Zip and binwalk remain.

## Phase 2 addendum — native desktop shell

The initial PySide6 shell is implemented without replacing or rewriting the
forensic analysis engine. It now provides Home, Case Management, and Settings
screens; navigation; new-case intake with a custody event; case listing and
details; custody-chain verification; ZIP bundle export; local JSON settings;
light/dark themes; rotating local logs; and guarded temporary-folder cleanup.
The existing Streamlit entry point remains available.

`CaseStore.list()` retains the legacy Streamlit metadata-list contract, while
`list_all()` and `case_info()` provide the desktop case view. Malformed custody
records are surfaced as a case warning and fail verification rather than
crashing the case view.

Validation on the existing Python 3.14 virtual environment:

- `QT_QPA_PLATFORM=offscreen python -m pytest -q`: **83 passed, 2 skipped**,
  with the same pandas warning. The skips remain the missing 7-Zip and binwalk
  checks.
- `python -m compileall -q desktop smartwatch_fw tests\test_desktop_ui.py`:
  passed.
- Three Qt tests cover navigation/opening a case, case creation and custody,
  and settings persistence.

The desktop shell is not yet a full replacement for the Streamlit workflow:
analysis worker-thread UX, graph screens, report preview, packaged `.exe`,
network-disabled frozen execution, and clean-machine verification remain
unimplemented. FIT decoding remains unchanged. Phase 3 must be approved
separately before proceeding.
