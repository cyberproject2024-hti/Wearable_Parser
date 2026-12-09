import json
import os
import sqlite3
import sys
import time
import zipfile
from datetime import datetime, timedelta

import pandas as pd
import pytest
from matplotlib.figure import Figure

from smartwatch_fw import AnalysisCancelled, Analyzer, Case
from smartwatch_fw.casestore import CaseStore, sanitize_case_id
from smartwatch_fw.insights import build_insights
from smartwatch_fw.report import build_report_model
from smartwatch_fw.settings import AppSettings
from smartwatch_fw import ingest, service, store, tools
from desktop.logging_setup import configure_logging


def test_case_store_persists_case_metadata_and_exports_to_path(tmp_path):
    case_store = CaseStore(tmp_path / "cases")
    case = case_store.create_case("SWF-test-case", "examiner", "reference")
    case.log("intake", note="source recorded")
    case_store.save(
        case,
        pd.DataFrame(columns=["ts", "metric", "value"]),
        pd.DataFrame(columns=["category", "key", "value"]),
        {"overall": {"status": "NO_HUMAN_METRICS"}},
        {"case_id": case.id, "files": []},
        "<p>report</p>",
    )

    persisted_case = json.loads((case.root / "case.json").read_text(encoding="utf-8"))
    assert persisted_case == {
        "authority": "reference",
        "case_id": "SWF-test-case",
        "examiner": "examiner",
    }
    assert case_store.load(case.id)[-1] == "<p>report</p>"
    assert case_store.verify(case.id)

    bundle_path = case_store.bundle_to_path(case.id, tmp_path / "exports" / "case.zip")
    with zipfile.ZipFile(bundle_path) as bundle:
        assert {"case.json", "custody.jsonl", "report.html"}.issubset(bundle.namelist())


def test_case_store_reads_legacy_case_without_case_json(tmp_path, monkeypatch):
    case = Case("legacy-case", "examiner", "reference", tmp_path / "cases")
    legacy = CaseStore(tmp_path / "cases")
    legacy.save(
        case,
        pd.DataFrame({"ts": [pd.Timestamp("2024-01-01", tz="UTC")]}),
        pd.DataFrame(columns=["category", "key", "value", "surface", "artifact", "vendor", "confidence"]),
        {"overall": {"status": "NO_HUMAN_METRICS"}},
        {"case_id": case.id},
        "<p>legacy</p>",
    )
    monkeypatch.setattr(store, "CASES", tmp_path / "cases")

    assert not (case.root / "case.json").exists()
    assert store.load(case.id)[-1] == "<p>legacy</p>"


def test_case_store_purges_only_analyzed_cases_older_than_30_days(tmp_path):
    case_store = CaseStore(tmp_path / "cases")
    expired = case_store.create_case("expired-case", "examiner", "reference")
    expired.log("evidence_registered", name="original.zip")
    (expired.root / "original.zip").write_bytes(b"evidence")
    case_store.save(
        expired,
        pd.DataFrame(columns=["ts", "metric", "value"]),
        pd.DataFrame(columns=["category", "key", "value"]),
        {"overall": {"status": "NO_HUMAN_METRICS"}},
        {"case_id": expired.id},
        "<p>report</p>",
    )
    recent = case_store.create_case("recent-case", "examiner", "reference")
    case_store.save(
        recent,
        pd.DataFrame(columns=["ts", "metric", "value"]),
        pd.DataFrame(columns=["category", "key", "value"]),
        {"overall": {"status": "NO_HUMAN_METRICS"}},
        {"case_id": recent.id},
        "<p>report</p>",
    )
    unanalysed = case_store.create_case("unanalysed-case", "examiner", "reference")

    expired_stamp = time.time() - 31 * 24 * 60 * 60
    for filename in ("meta.json", "report.html"):
        path = expired.root / filename
        os.utime(path, (expired_stamp, expired_stamp))

    assert case_store.purge_expired() == ["expired-case"]
    assert not expired.root.exists()
    assert recent.root.exists()
    assert unanalysed.root.exists()


def test_case_store_manually_deletes_entire_case_bundle(tmp_path):
    case_store = CaseStore(tmp_path / "cases")
    case = case_store.create_case("delete-me", "examiner", "reference")
    evidence = case.root / "evidence.bin"
    evidence.write_bytes(b"original evidence")

    case_store.delete_case(case.id)

    assert not case.root.exists()
    assert not evidence.exists()


def test_case_store_case_listing_handles_malformed_custody_events(tmp_path):
    case_store = CaseStore(tmp_path / "cases")
    case = case_store.create_case("malformed-custody", "examiner", "reference")
    (case.root / "custody.jsonl").write_text("[]\n", encoding="utf-8")

    details = case_store.case_info(case.id)

    assert details["case_id"] == case.id
    assert details["custody_error"]
    assert not case_store.verify(case.id)


def test_settings_round_trip(tmp_path):
    settings_path = tmp_path / "settings.json"
    expected = AppSettings(
        data_dir=str(tmp_path / "data"),
        default_export_dir=str(tmp_path / "exports"),
        timezone="Asia/Kolkata",
        appearance="dark",
        log_level="DEBUG",
        examiner_name="Examiner",
    )

    expected.save(settings_path)

    assert AppSettings.load(settings_path) == expected


def test_log_retention_prunes_old_archives_when_logging_is_configured(tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    archives = [
        log_dir / f"wearable-parser.log.{date}"
        for date in ("2024-01-01", "2024-01-02", "2024-01-03")
    ]
    for archive in archives:
        archive.write_text("old log", encoding="utf-8")

    settings = AppSettings(log_dir=str(log_dir), log_retention_days=1)
    logger = configure_logging(settings, log_dir)

    assert not archives[0].exists()
    assert not archives[1].exists()
    assert archives[2].exists()
    assert logger.handlers[0].backupCount == 1


def test_default_case_store_uses_local_app_data_on_windows(tmp_path, monkeypatch):
    if sys.platform != "win32":
        pytest.skip("Windows-specific default data location")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    assert CaseStore().root == tmp_path / "WearableParser" / "cases"


def test_bundled_tool_resolution_precedes_path_lookup(tmp_path, monkeypatch):
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    bundled = tools_dir / "tshark.exe"
    bundled.write_bytes(b"")
    monkeypatch.setattr(tools.shutil, "which", lambda _name: "path-tshark")

    assert tools.resolve_tool("tshark", tools_dir) == str(bundled)


def test_python_tool_venv_is_searched_for_binwalk(tmp_path, monkeypatch):
    tools_dir = tmp_path / "tools"
    script = tools_dir / "python-tools" / "Scripts" / "binwalk3.exe"
    script.parent.mkdir(parents=True)
    script.write_bytes(b"")
    monkeypatch.setattr(tools.shutil, "which", lambda _name: None)

    assert tools.resolve_tool("binwalk", tools_dir) == str(script)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../case", "..-case"),
        ("CON", "CASE-CON"),
        ("report. ", "report"),
        ("案件-é", "案件-é"),
    ],
)
def test_case_id_sanitization(raw, expected):
    assert sanitize_case_id(raw) == expected


def test_cancelled_service_run_saves_no_partial_analysis(tmp_path):
    case = CaseStore(tmp_path / "cases").create_case(
        "cancelled-case", "examiner", "reference"
    )
    evidence = tmp_path / "heart_rate.csv"
    evidence.write_text(
        "timestamp,heart_rate\n2024-01-01T08:00:00Z,70\n", encoding="utf-8"
    )

    with pytest.raises(AnalysisCancelled):
        service.run_analysis(
            case, [evidence], "Unknown", "other", "UTC", should_cancel=lambda: True
        )

    assert not (case.root / "samples.csv.gz").exists()
    assert not (case.root / "outcome.json").exists()
    events = [
        json.loads(line)
        for line in (case.root / "custody.jsonl").read_text().splitlines()
    ]
    assert any(event["action"] == "analysis_cancelled" for event in events)
    assert any(
        event["action"] == "VERIFIED"
        and event["details"]["phase"] == "after_analysis"
        for event in events
    )


def test_external_subprocess_can_be_cancelled():
    started = time.monotonic()
    with pytest.raises(AnalysisCancelled):
        tools.run_command(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            10,
            should_cancel=lambda: time.monotonic() - started >= 0.1,
        )


def test_service_analysis_persists_and_reopens_a_case(tmp_path):
    case_store = CaseStore(tmp_path / "cases")
    case = case_store.create_case("service-case", "examiner", "reference")
    evidence = tmp_path / "heart_rate.csv"
    start = datetime(2024, 1, 1)
    evidence.write_text(
        "timestamp,heart_rate\n"
        + "".join(
            f"{(start + timedelta(minutes=minute)).isoformat()},"
            f"{70 + (start + timedelta(minutes=minute)).hour % 10}\n"
            for minute in range(5 * 24 * 60)
        ),
        encoding="utf-8",
    )

    meta = service.run_analysis(case, [evidence], "Family", "cloud", "UTC")
    loaded = service.load_analysis(case.id, case_store.root, "UTC")

    assert meta["status"] == "HUMAN_METRICS_AVAILABLE"
    assert loaded["outcome"]["overall"]["status"] == meta["status"]
    assert loaded["sections"]
    assert loaded["html"]
    ingest = next(
        event
        for event in case_store.custody(case.id)
        if event["action"] == "INGEST"
    )
    loaded_evidence = loaded["report_case"].evidence[str(evidence.resolve())]
    assert loaded_evidence["sha256"] == ingest["artifact_sha256"]
    assert service.build_pdf_for_analysis(loaded).startswith(b"%PDF")
    assert (case.root / "case.json").is_file()


def test_csv_row_cap_is_reported_without_including_extra_rows(tmp_path, monkeypatch):
    monkeypatch.setattr("smartwatch_fw.analysis.MAX_CSV_ROWS", 2)
    evidence = tmp_path / "steps.csv"
    evidence.write_text(
        "timestamp,steps\n"
        "2024-01-01T08:00:00Z,10\n"
        "2024-01-01T09:00:00Z,20\n"
        "2024-01-01T10:00:00Z,30\n",
        encoding="utf-8",
    )
    case = Case("truncated-csv", "examiner", "reference", tmp_path / "cases")

    outcome, samples, findings, profile = Analyzer(case, "other", "UTC").run([evidence])
    insights = build_insights(samples, findings, profile, "UTC")
    report_sections = build_report_model(
        case, samples, findings, profile, outcome, "UTC", {"files": [evidence.name]}, insights
    )

    assert len(samples) == 2
    assert len(outcome["truncation_notes"]) == 1
    assert "later rows were not analysed" in outcome["truncation_notes"][0]
    quality = next(section for section in report_sections if section["title"] == "Data quality and limitations")
    assert "analysis limit" in quality["tables"][0][1].iloc[0]["Issue"]


def test_sqlite_row_cap_and_windows_uri_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SQLITE_MAX_ROWS", 2)
    evidence_dir = tmp_path / "space # percent % Unicode é"
    evidence_dir.mkdir()
    evidence = evidence_dir / "watch.db"
    connection = sqlite3.connect(evidence)
    connection.execute(
        "CREATE TABLE MI_BAND_ACTIVITY_SAMPLE (TIMESTAMP TEXT, HEART_RATE REAL, STEPS REAL)"
    )
    connection.executemany(
        "INSERT INTO MI_BAND_ACTIVITY_SAMPLE VALUES (?, ?, ?)",
        [
            ("2024-01-01T08:00:00Z", 70, 10),
            ("2024-01-01T09:00:00Z", 71, 20),
            ("2024-01-01T10:00:00Z", 72, 30),
        ],
    )
    connection.commit()
    connection.close()

    case = Case("truncated-sqlite", "examiner", "reference", tmp_path / "cases")
    outcome, samples, _, _ = Analyzer(case, "other", "UTC").run([evidence])

    assert len(samples) == 4
    assert any("exceeded the 2-row analysis limit" in note for note in outcome["truncation_notes"])


def test_diagnostics_remain_offline_when_llm_flags_are_set(monkeypatch):
    from smartwatch_fw.explain import diagnose

    monkeypatch.setenv("SWF_LLM_EXPLAIN", "1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")

    assert diagnose(RuntimeError("offline"))["llm_commentary"] == ""


def test_insights_expose_figure_and_png_without_pyplot(tmp_path):
    evidence = tmp_path / "heart_rate.csv"
    evidence.write_text(
        "timestamp,heart_rate\n"
        "2024-01-01T08:00:00Z,70\n"
        "2024-01-02T08:00:00Z,72\n",
        encoding="utf-8",
    )
    case = Case("figure-accessor", "examiner", "reference", tmp_path / "cases")
    outcome, samples, findings, profile = Analyzer(case, "other", "UTC").run([evidence])
    insights = build_insights(samples, findings, profile, "UTC")
    figure = insights["figure"]("report_hr_timeline")

    assert isinstance(figure, Figure)
    assert insights["fig"]("report_hr_timeline").startswith(b"\x89PNG")
