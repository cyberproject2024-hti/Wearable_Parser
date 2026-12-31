from __future__ import annotations

import pandas as pd

from smartwatch_fw import Analyzer, Case, catalog
from smartwatch_fw.insights import METRIC_LABELS, build_insights
from smartwatch_fw.report import build_report, build_report_model
from smartwatch_fw.report_pdf import build_pdf, table
from smartwatch_fw import service
from smartwatch_fw.profile import build_report_headline
from smartwatch_fw.profile import build_profile
from smartwatch_fw.insights import choose_granularity


def test_regular_short_window_is_not_labelled_sparse():
    timestamps = pd.to_datetime(
        [f"2024-01-01T08:{minute:02d}:00Z" for minute in range(46)],
        utc=True,
    )
    samples = pd.DataFrame({
        "ts": timestamps,
        "metric": ["heart_rate"] * 46,
        "value": [70.0] * 46,
    })
    headline = build_report_headline(
        samples,
        {"metrics": {}, "claims": []},
        scope={"participant_text": "user-designated participant ID P-1"},
    )
    assert headline["status"] == "INSUFFICIENT_DATA"
    assert "46 sample(s)" in headline["headline"]
    assert "median interval 1.0 minute(s)" in headline["headline"]
    assert "45.0 minute(s)" in headline["headline"]
    assert "too short for trend or behavioural conclusions" in headline["headline"]
    assert "too sparse" not in headline["headline"]


def test_subminute_sampling_interval_is_reported_in_seconds():
    samples = pd.DataFrame({
        "ts": pd.date_range("2024-01-01T08:00:00Z", periods=3, freq="s"),
        "metric": ["heart_rate"] * 3,
        "value": [70.0, 71.0, 72.0],
    })
    headline = build_report_headline(samples, {"metrics": {}, "claims": []})
    assert "median interval 1.0 second(s)" in headline["headline"]


def test_granularity_rule_boundaries():
    assert choose_granularity(0.5) == "raw samples"
    assert choose_granularity(47.9) == "hourly"
    assert choose_granularity(48.0) == "daily"
    assert choose_granularity(13 * 24) == "daily"
    assert choose_granularity(14 * 24) == "weekly"
    assert choose_granularity(90 * 24) == "monthly"


def test_acquisition_catalog_exposes_extracted_and_live_intake():
    assert catalog.INTERFACES["device"][0] == "Extracted Data"
    assert catalog.INTERFACES["network"][0] == "Network logs"
    assert catalog.INTERFACES["live"][0] == "Live Data Acquisition"
    assert set(catalog.INTERFACES) == {"device", "network", "live"}
    assert "other" not in catalog.INTERFACES
    assert catalog.ACQUISITION_SUBTYPES["live"] == []
    assert catalog.ACQUISITION_SUBTYPES["device"] == ["CSV", "TSV", "ZIP", "TAR", "XLSX"]
    assert catalog.ACQUISITION_SUBTYPES["network"] == [
        "Device traffic",
        "BLE logs (.pcap, .pcapng)",
    ]


def test_sparse_sleep_and_spo2_use_tables(tmp_path):
    rows = []
    for minute in range(3):
        rows.append({
            "ts": pd.Timestamp("2024-01-01T08:00:00Z") + pd.Timedelta(hours=minute),
            "metric": "sleep_duration",
            "value": 6.0 + minute,
            "device": "watch",
            "surface": "other",
            "artifact": "sleep.csv",
            "vendor": "csv",
            "participant_id": None,
        })
    for minute in range(6):
        rows.append({
            "ts": pd.Timestamp("2024-01-01T09:00:00Z") + pd.Timedelta(minutes=minute),
            "metric": "spo2",
            "value": 97.0 + minute * 0.1,
            "device": "watch",
            "surface": "other",
            "artifact": "spo2.csv",
            "vendor": "csv",
            "participant_id": None,
        })
    samples = pd.DataFrame(rows)
    prof = build_profile(samples)
    insights = build_insights(samples, pd.DataFrame(), prof, "UTC")
    case = Case("SPARSE-VITALS", "test", "reference", tmp_path / "cases")
    outcome = {
        "overall": {"status": "HUMAN_METRICS_AVAILABLE", "headline": "Vitals recovered"},
        "determinations": [],
        "sanity": {},
    }
    sections = build_report_model(
        case,
        samples,
        pd.DataFrame(),
        prof,
        outcome,
        "UTC",
        {"files": ["sleep.csv", "spo2.csv"]},
        insights,
    )
    titles = [section["title"] for section in sections]
    assert "Sleep" in titles
    assert "SpO2" in titles
    sleep = next(section for section in sections if section["title"] == "Sleep")
    spo2 = next(section for section in sections if section["title"] == "SpO2")
    assert sleep["tables"]
    assert spo2["tables"]
    assert {
        "report_metric_sleep_duration",
        "report_metric_spo2",
    }.issubset(insights["report_figures"])


def test_dense_sleep_and_spo2_use_charts(tmp_path):
    rows = []
    for minute in range(7):
        rows.append({
            "ts": pd.Timestamp("2024-01-01T08:00:00Z") + pd.Timedelta(hours=minute),
            "metric": "sleep_duration",
            "value": 6.0 + minute * 0.1,
            "device": "watch",
            "surface": "other",
            "artifact": "sleep.csv",
            "vendor": "csv",
            "participant_id": None,
        })
        rows.append({
            "ts": pd.Timestamp("2024-01-01T09:00:00Z") + pd.Timedelta(minutes=minute),
            "metric": "spo2",
            "value": 97.0 + minute * 0.1,
            "device": "watch",
            "surface": "other",
            "artifact": "spo2.csv",
            "vendor": "csv",
            "participant_id": None,
        })
    samples = pd.DataFrame(rows)
    prof = build_profile(samples)
    insights = build_insights(samples, pd.DataFrame(), prof, "UTC")
    assert "report_metric_sleep_duration" in insights["report_figures"]
    assert "report_metric_spo2" in insights["report_figures"]


def test_each_recovered_metric_gets_its_own_graph_with_trend_facts():
    base_values = {
        "heart_rate": 70.0,
        "steps": 10.0,
        "steps_daily": 1000.0,
        "spo2": 97.0,
        "distance": 1.0,
        "calories": 100.0,
        "battery": 80.0,
        "sleep_duration": 7.0,
        "hrv": 40.0,
        "skin_temp": 32.0,
    }
    base_values.update({
        metric: 5.0 for metric in METRIC_LABELS if metric not in base_values
    })
    base_values["custom_signal"] = 5.0
    rows = []
    for metric, value in base_values.items():
        observations = (
            ((0, 0.0),)
            if metric == "custom_signal"
            else ((0, 0.0), (1, 2.0))
        )
        for minute, offset in observations:
            rows.append({
                "ts": pd.Timestamp("2024-01-01T08:00:00Z")
                + pd.Timedelta(minutes=minute),
                "metric": metric,
                "value": value + offset,
                "device": "watch",
                "surface": "other",
                "artifact": f"{metric}.csv",
                "vendor": "csv",
                "participant_id": None,
            })
    samples = pd.DataFrame(rows)
    insights = build_insights(
        samples,
        pd.DataFrame(columns=["category", "key", "value", "artifact"]),
        build_profile(samples),
        "UTC",
    )

    expected_figures = {
        "report_hr_timeline"
        if metric == "heart_rate"
        else f"report_metric_{metric}"
        for metric in base_values
    }
    assert set(insights["report_figures"]) == expected_figures
    assert len(insights["report_figures"]) == len(base_values)
    for figure_name in insights["report_figures"]:
        assert insights["figure"](figure_name) is not None
        caption = insights["report_captions"][figure_name]
        assert "min " in caption
        assert "median " in caption
        assert "mean " in caption
        assert "max " in caption
        assert "first-to-last change" in caption
        if figure_name == "report_metric_custom_signal":
            assert "A trend cannot be established from one observation" in caption


def test_pdf_status_columns_keep_long_words_unbroken():
    frame = pd.DataFrame({
        "Status": ["CONTAINER", "EXTRACTED", "APPLICATION_PAYLOAD_ENCRYPTED"],
    })
    pdf_table = table(frame)
    longest_word = max(len(value) for value in frame["Status"])
    status_width = pdf_table._argW[0] / 1
    assert status_width >= longest_word


def test_protected_html_design_elements_remain(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "timestamp,heart_rate\n2024-01-01T08:00:00Z,70\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    html, pdf, _sections, _insights = _render(
        case, outcome, samples, findings, profile
    )
    assert "Smartwatch Evidence Analysis Report" in html
    assert 'class="conclusion ' in html
    assert "FOR AUTHORISED OFFICIAL USE ONLY" in html
    assert pdf.startswith(b"%PDF")


def test_short_hr_chart_breaks_gaps_and_has_one_panel(tmp_path):
    path = tmp_path / "heart_rate.csv"
    rows = ["timestamp,heart_rate"]
    start = pd.Timestamp("2024-01-01T08:00:00Z")
    for minute in list(range(10)) + list(range(50, 70)):
        timestamp = (start + pd.Timedelta(minutes=minute)).isoformat()
        rows.append(f"{timestamp},{70 + minute % 5}")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    insights = build_insights(samples, findings, profile, "UTC")
    figure = insights["figure"]("report_hr_timeline")

    assert figure is not None
    assert len(figure.axes) == 1
    axis = figure.axes[0]
    assert axis.get_ylim()[1] - axis.get_ylim()[0] >= 40.0
    navy_segments = [
        line for line in axis.lines
        if getattr(line, "get_color", lambda: None)() == "#1F3A5F"
        and getattr(line, "get_linewidth", lambda: None)() == 1.7
    ]
    assert len(navy_segments) == 2
    assert all(line.get_marker() == "o" for line in navy_segments)
    assert axis.get_title(loc="left").startswith(
        "Recorded heart rate, analysis window"
    )
    assert axis.get_ylabel() == "Heart rate (beats per minute, bpm)"
    assert axis.get_xlabel() == "Time of day, 01 Jan 2024 (UTC)"
    legend_labels = [text.get_text() for text in axis.get_legend().get_texts()]
    assert any(label.startswith("Median ") for label in legend_labels)
    assert any(label.startswith("Typical range (IQR ") for label in legend_labels)
    assert {text.get_text().split()[0] for text in axis.texts} == {"min", "max"}
    caption = insights["report_captions"]["report_hr_timeline"]
    assert "X axis:" in caption
    assert "Y axis:" in caption
    assert "n=30" in caption
    assert "median sampling interval" in caption
    assert "max(30 minutes, 3×" in caption


def test_short_irregular_sampling_does_not_break_chart_into_many_segments():
    rows = []
    start = pd.Timestamp("2024-01-01T08:00:00Z")
    for metric, value in (("heart_rate", 70.0), ("spo2", 97.0)):
        for second in range(10):
            rows.append({
                "ts": start + pd.Timedelta(seconds=second),
                "metric": metric,
                "value": value + second / 10,
                "device": "watch",
                "surface": "other",
                "artifact": "export.csv",
                "vendor": "csv",
                "participant_id": None,
            })
        rows.append({
            "ts": start + pd.Timedelta(minutes=10),
            "metric": metric,
            "value": value + 1,
            "device": "watch",
            "surface": "other",
            "artifact": "export.csv",
            "vendor": "csv",
            "participant_id": None,
        })

    samples = pd.DataFrame(rows)
    insights = build_insights(samples, pd.DataFrame(), build_profile(samples), "UTC")
    for figure_name in ("report_hr_timeline", "report_metric_spo2"):
        figure = insights["figure"](figure_name)
        chart_segments = [
            line for line in figure.axes[0].lines
            if line.get_color() == "#1F3A5F" and line.get_marker() == "o"
        ]
        assert len(chart_segments) == 1
        assert "max(30 minutes, 3×" in insights["report_captions"][figure_name]


def _analyze(path, tmp_path):
    case = Case(f"REPORT-{path.stem}", "test", "reference", tmp_path / "cases")
    outcome, samples, findings, profile = Analyzer(case, "other", "UTC").run([path])
    return case, outcome, samples, findings, profile


def _render(case, outcome, samples, findings, profile):
    insights = build_insights(samples, findings, profile, "UTC")
    meta = {"files": [item["name"] for item in case.evidence.values()], "family": "Unverified Watch"}
    html = build_report(case, samples, findings, profile, outcome, "UTC", meta, insights)
    pdf = build_pdf(case, samples, findings, profile, outcome, "UTC", meta, insights)
    sections = build_report_model(case, samples, findings, profile, outcome, "UTC", meta, insights)
    return html, pdf, sections, insights


def test_heart_rate_only_report_omits_other_categories_and_checks_stats(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "start_time,value_1\n"
        "2024-01-01T08:00:00Z,70\n"
        "2024-01-02T08:00:00Z,90\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, pdf, sections, insights = _render(case, outcome, samples, findings, profile)

    assert pdf.startswith(b"%PDF")
    assert "Heart rate" in html
    assert "Steps" not in html
    assert "Sleep" not in html
    assert "Human behaviour" not in html
    assert "Device states" not in html
    assert "Unverified Watch" not in html
    stats = insights["report_stats"].iloc[0]
    assert stats["Valid records"] == len(samples) == 2
    assert stats["Mean"] == 80
    assert stats["Minimum"] == 70
    assert stats["Maximum"] == 90
    assert "report_hr_timeline" in insights["report_figures"]
    assert insights["report_figures"] == ["report_hr_timeline"]
    assert [section["title"] for section in sections] == [
        "Chain of custody",
        "Evidence overview",
        "Visual analysis",
        "Notable observations",
    ]
    assert "Chain of custody" in html
    assert "Device summary" not in html
    assert "Human-related data coverage" not in html
    assert "Analysis parameters" not in html
    assert "Recovered metrics" not in html
    assert "Method notes" not in html


def test_live_report_places_coverage_before_findings_and_marks_parsed_data(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "timestamp,heart_rate\n"
        "2024-01-01T08:00:00Z,70\n"
        "2024-01-01T08:01:00Z,72\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    meta = {
        "files": [path.name],
        "input_evidence": [{"name": path.name, "sha256": "a" * 64}],
        "live_acquisitions": [
            {
                "acquisition_id": "acq-1",
                "acquisition_method": "live_adb",
                "device": {"manufacturer": "Test", "model": "Watch"},
                "selected_options": {
                    "include_device_context": False,
                    "include_vendor_exports": False,
                },
                "files": [
                    {
                        "path": path.name,
                        "source_path": "/sdcard/Android/data/com.test/heart_rate.csv",
                        "acquisition_method": "adb_pull",
                    }
                ],
                "searched_locations": [
                    {
                        "location": "/sdcard/Android/data/com.test",
                        "status": "listed",
                        "reason": None,
                    }
                ],
                "access_results": [],
                "command_failures": {},
                "app_presence": [],
                "acquisition_status": "PARTIAL",
            }
        ],
        "custody_summary": {
            "report_snapshot": {
                "custody_chain_result": "MATCH",
                "summary_rows": [
                    {
                        "Case ID": case.id,
                        "Evidence ID": "acq-1",
                        "Examiner": "examiner",
                        "Acquisition method": "live_adb",
                        "Acquisition time": "2024-01-01T08:00:00Z",
                        "Timezone": "UTC",
                        "Source device": "Test · Watch",
                        "File count": 1,
                        "Package inventory SHA-256 at intake": "b" * 64,
                        "Package inventory SHA-256 before analysis": "b" * 64,
                        "Package inventory SHA-256 at report generation": "b" * 64,
                        "Result": "MATCH",
                        "Custody log entries": 5,
                    }
                ],
                "file_rows": [],
            }
        },
    }
    insights = build_insights(samples, findings, profile, "UTC")

    sections = build_report_model(
        case, samples, findings, profile, outcome, "UTC", meta, insights
    )
    titles = [section["title"] for section in sections]
    assert titles[:4] == [
        "Chain of custody",
        "Device summary",
        "Human-related data coverage",
        "Evidence overview",
    ]
    coverage = next(
        section
        for section in sections
        if section["title"] == "Human-related data coverage"
    )["tables"][0][1].set_index("Category")
    assert coverage.loc["Heart rate", "Status"] == "PARSED"
    assert coverage.loc["Heart rate", "Record count"] == 2
    assert coverage.loc["Sleep", "Status"] == "NOT_FOUND"
    assert coverage.loc["App presence", "Status"] == "NOT_SELECTED"
    assert coverage.loc["Device info", "Status"] == "PARSED"
    html = build_report(
        case, samples, findings, profile, outcome, "UTC", meta, insights
    )
    pdf = build_pdf(case, samples, findings, profile, outcome, "UTC", meta, insights)
    assert pdf.startswith(b"%PDF")
    assert "Package inventory SHA-256 at intake" in html
    assert "No human-related health" not in html


def test_live_unknown_file_is_present_unparsed_without_empty_graph(tmp_path):
    path = tmp_path / "unknown.bin"
    path.write_bytes(b"\x00\x01unrecognized")
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    unsupported = next(
        item
        for item in outcome["determinations"]
        if item.get("artifact") == path.name
    )
    unsupported["status"] = "UNSUPPORTED"
    meta = {
        "files": [path.name],
        "live_acquisitions": [
            {
                "acquisition_id": "acq-unknown",
                "acquisition_method": "live_adb",
                "device": {},
                "selected_options": {"include_vendor_exports": True},
                "files": [
                    {
                        "path": path.name,
                        "source_path": "/sdcard/Download/unknown.bin",
                        "acquisition_method": "user_export",
                    }
                ],
                "searched_locations": [
                    {"location": "/sdcard/Download", "status": "listed"}
                ],
                "access_results": [],
                "command_failures": {},
                "app_presence": [],
            }
        ],
    }
    sections = build_report_model(
        case,
        samples,
        findings,
        profile,
        outcome,
        "UTC",
        meta,
        build_insights(samples, findings, profile, "UTC"),
    )
    coverage = next(
        section
        for section in sections
        if section["title"] == "Human-related data coverage"
    )["tables"][0][1].set_index("Category")
    assert coverage.loc["Other human-related data", "Status"] == "PRESENT_UNPARSED"
    assert "Visual analysis" not in [section["title"] for section in sections]


def test_participant_window_scopes_report_tables_and_visual_analysis(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "Id,timestamp,heart_rate,steps\n"
        "P-1,2024-01-01T08:00:00Z,70,10\n"
        "P-1,2024-01-01T08:01:00Z,75,20\n"
        "P-1,2024-01-01T08:02:00Z,80,30\n"
        "P-2,2024-01-01T08:01:00Z,110,40\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    insights = build_insights(samples, findings, profile, "UTC")
    meta = {"files": [path.name], "family": "Unverified Watch"}
    analysis = {
        "meta": meta,
        "samples": samples,
        "findings": findings,
        "outcome": outcome,
        "timezone": "UTC",
        "profile": profile,
        "insights": insights,
        "report_case": case,
    }

    scoped = service.build_participant_window_analysis(
        analysis,
        "P-1",
        "2024-01-01 08:01:00",
        "2024-01-01 08:02:00",
    )

    assert scoped["samples"].participant_id.tolist() == [
        "P-1", "P-1", "P-2", "P-1", "P-1", "P-2",
    ]
    assert scoped["scope"]["participant_id"] == "P-1"
    assert scoped["samples"].value.tolist() == [75.0, 80.0, 110.0, 20.0, 30.0, 40.0]
    assert set(scoped["samples"].metric) == {"heart_rate", "steps"}
    assert scoped["insights"]["report_stats"]["Valid records"].sum() == 6
    evidence_section = next(
        section
        for section in scoped["sections"]
        if section["title"] == "Evidence overview"
    )
    evidence_table = evidence_section["tables"][0][1]
    assert evidence_table["Valid records"].sum() == 6
    assert "user-designated participant ID P-1" in scoped["html"]
    assert "report label only; not matched against evidence" in scoped["html"]
    assert "2024-01-01 08:01:00 through 2024-01-01 08:02:00" in scoped["html"]
    assert service.build_pdf_for_analysis(scoped).startswith(b"%PDF")


def test_supplied_participant_id_is_label_when_evidence_has_no_ids(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "timestamp,heart_rate\n"
        "2024-01-01T08:00:00Z,70\n"
        "2024-01-01T08:01:00Z,75\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    insights = build_insights(samples, findings, profile, "UTC")
    analysis = {
        "meta": {"files": [path.name], "family": "Unverified Watch"},
        "samples": samples,
        "findings": findings,
        "outcome": outcome,
        "timezone": "UTC",
        "profile": profile,
        "insights": insights,
        "report_case": case,
    }

    scoped = service.build_participant_window_analysis(
        analysis,
        "research-subject-17",
        "2024-01-01 08:00:00",
        "2024-01-01 08:01:00",
    )

    assert scoped["scope"]["participant_identifiers_present"] is False
    assert (
        "user-designated participant ID research-subject-17"
        in scoped["html"]
    )
    assert "the evidence contains no participant identifiers" in scoped["html"]


def test_scoped_window_with_data_outside_shows_no_records_label(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "participant_id,timestamp,heart_rate\n"
        "P-1,2024-01-01T08:00:00Z,70\n"
        "P-1,2024-01-01T08:01:00Z,75\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)
    insights = build_insights(samples, findings, profile, "UTC")
    analysis = {
        "meta": {"files": [path.name], "family": "Unverified Watch"},
        "samples": samples,
        "findings": findings,
        "outcome": outcome,
        "timezone": "UTC",
        "profile": profile,
        "insights": insights,
        "report_case": case,
    }

    scoped = service.build_participant_window_analysis(
        analysis,
        "P-1",
        "2025-01-01 08:00:00",
        "2025-01-01 09:00:00",
    )
    evidence_section = next(
        section
        for section in scoped["sections"]
        if section["title"] == "Evidence overview"
    )
    evidence_table = evidence_section["tables"][0][1]
    assert evidence_table.iloc[0]["Available timestamp range"].startswith(
        "No records in this window"
    )
    assert "outside this window" in evidence_table.iloc[0]["Available timestamp range"]


def test_steps_only_report_contains_step_analyses_only(tmp_path):
    path = tmp_path / "steps.csv"
    path.write_text(
        "timestamp,steps\n"
        "2024-01-01T08:00:00Z,30\n"
        "2024-01-01T09:00:00Z,20\n"
        "2024-01-03T08:00:00Z,50\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, pdf, sections, insights = _render(case, outcome, samples, findings, profile)

    assert pdf.startswith(b"%PDF")
    assert "Steps" in html
    assert "Heart rate" not in html
    assert "Physiological analysis" not in html
    assert insights["report_daily"].to_dict("records") == [
        {"Date": "2024-01-01", "Recorded steps": 50.0, "Aggregation basis": "Sum of interval records"},
        {"Date": "2024-01-03", "Recorded steps": 50.0, "Aggregation basis": "Sum of interval records"},
    ]
    assert "report_metric_steps" in insights["report_figures"]
    assert "report_hr_timeline" not in insights["report_figures"]
    assert [section["title"] for section in sections] == [
        "Chain of custody",
        "Evidence overview",
        "Visual analysis",
        "Notable observations",
    ]


def test_combined_metrics_are_separate_and_have_no_unsupported_correlation(tmp_path):
    path = tmp_path / "combined.csv"
    path.write_text(
        "timestamp,heart_rate,steps\n"
        "2024-01-01T08:00:00Z,70,10\n"
        "2024-01-01T09:00:00Z,80,20\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, pdf, sections, insights = _render(case, outcome, samples, findings, profile)

    assert pdf.startswith(b"%PDF")
    assert "Heart rate" in html and "Steps" in html
    assert "correlation" not in html.lower()
    assert "Human behaviour" not in html
    assert insights["report_figures"] == [
        "report_hr_timeline",
        "report_metric_steps",
    ]
    assert [section["title"] for section in sections] == [
        "Chain of custody",
        "Evidence overview",
        "Visual analysis",
        "Notable observations",
    ]


def test_unsupported_and_empty_inputs_report_status_without_empty_analysis(tmp_path):
    unsupported = tmp_path / "unknown.bin"
    unsupported.write_bytes(b"plain unrecognised data")
    empty = tmp_path / "empty.csv"
    empty.write_bytes(b"")

    for path in (unsupported, empty):
        case, outcome, samples, findings, profile = _analyze(path, tmp_path)
        html, pdf, sections, _ = _render(case, outcome, samples, findings, profile)
        assert pdf.startswith(b"%PDF")
        assert "Parsing status" in html
        assert "Visual analysis" not in html
        assert "Human behaviour" not in html
        assert "Recovered metrics" not in html
        assert sections[0]["title"] == "Chain of custody"
        assert sections[1]["title"] == "Evidence overview"
        assert sections[-1]["title"] == "Data quality and limitations"


def test_duplicate_and_conflicting_records_are_reported_consistently(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "start_time,value_1\n"
        "2024-01-01T08:00:00Z,70\n"
        "2024-01-01T08:00:00Z,70\n"
        "2024-01-01T08:00:00Z,75\n"
        "2024-01-01T09:00:00Z,80\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, pdf, sections, _ = _render(case, outcome, samples, findings, profile)

    assert pdf.startswith(b"%PDF")
    assert outcome["sanity"]["duplicate_samples_removed"] == 1
    assert "Exact duplicate samples removed" in html
    assert "Conflicting values at the same timestamp" in html
    assert "excluded from derived daily and hourly aggregates" in html
    assert len(samples) == 3


def test_missing_timestamps_are_reported_as_unmapped_without_time_charts(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text("value_1\n70\n75\n", encoding="utf-8")
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, pdf, sections, insights = _render(case, outcome, samples, findings, profile)

    assert pdf.startswith(b"%PDF")
    assert samples.empty
    assert insights["report_figures"] == []
    assert outcome["determinations"][0]["status"] in html
    assert "unrecognised content" in html.lower()
    assert "Visual analysis" not in html
    assert sections[-1]["title"] == "Data quality and limitations"


def test_conflicting_daily_totals_are_not_summed_and_are_flagged_on_metric_chart(tmp_path):
    path = tmp_path / "dailyActivity.csv"
    path.write_text(
        "ActivityDate,TotalSteps\n"
        "1/1/2024,100\n"
        "1/1/2024,120\n",
        encoding="utf-8",
    )
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, pdf, _, insights = _render(case, outcome, samples, findings, profile)

    assert pdf.startswith(b"%PDF")
    assert insights["report_daily"].empty
    assert insights["report_figures"] == ["report_metric_steps_daily"]
    assert "conflicting observation(s) are shown individually" in insights[
        "report_captions"
    ]["report_metric_steps_daily"]
    assert "Conflicting daily step totals" in html
    assert insights["report_conflicts"]["daily_total_dates"] == 1


def test_single_sample_metric_gets_a_graph_with_descriptive_facts(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text("start_time,value_1\n2024-01-01T08:00:00Z,70\n", encoding="utf-8")
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, _, sections, insights = _render(case, outcome, samples, findings, profile)

    assert insights["report_figures"] == ["report_hr_timeline"]
    assert "Visual analysis" in html
    assert "Not available for this evidence" not in html
    caption = insights["report_captions"]["report_hr_timeline"]
    assert "min 70 bpm" in caption
    assert "median 70 bpm" in caption
    assert "max 70 bpm" in caption
    assert "A trend cannot be established from one observation" in caption
    axis = insights["figure"]("report_hr_timeline").axes[0]
    assert any(line.get_marker() == "o" for line in axis.lines)
    assert any(line.get_linestyle() == "--" for line in axis.lines)
    assert any("min/max 70 bpm" in text.get_text() for text in axis.texts)
    visual = next(section for section in sections if section["title"] == "Visual analysis")
    assert len(visual["figures"]) == 1
    assert [section["title"] for section in sections] == [
        "Chain of custody",
        "Evidence overview",
        "Visual analysis",
        "Notable observations",
    ]
