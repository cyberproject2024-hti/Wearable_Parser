from __future__ import annotations

import pandas as pd

from smartwatch_fw import Analyzer, Case
from smartwatch_fw.insights import build_insights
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


def test_granularity_rule_boundaries():
    assert choose_granularity(0.5) == "raw samples"
    assert choose_granularity(47.9) == "hourly"
    assert choose_granularity(48.0) == "daily"
    assert choose_granularity(13 * 24) == "daily"
    assert choose_granularity(14 * 24) == "weekly"
    assert choose_granularity(90 * 24) == "monthly"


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
    assert not {"report_sleep_timeline", "report_spo2_timeline"} & set(insights["report_figures"])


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
    assert "report_sleep_timeline" in insights["report_figures"]
    assert "report_spo2_timeline" in insights["report_figures"]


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
    for minute in list(range(10)) + list(range(20, 30)):
        rows.append(f"2024-01-01T08:{minute:02d}:00Z,{70 + minute % 5}")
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
        and getattr(line, "get_linewidth", lambda: None)() == 1.1
    ]
    assert len(navy_segments) == 2
    caption = insights["report_captions"]["report_hr_timeline"]
    assert "X axis:" in caption
    assert "Y axis:" in caption
    assert "n=20" in caption
    assert "median sampling interval" in caption
    assert "2.5×" in caption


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
    assert "report_daily_hr" in insights["report_figures"]
    assert [section["title"] for section in sections] == [
        "Evidence overview",
        "Analysis parameters",
        "Recovered metrics",
        "Visual analysis",
        "Notable observations",
        "Method notes",
    ]


def test_participant_window_scopes_report_tables_and_visual_analysis(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text(
        "Id,timestamp,heart_rate\n"
        "P-1,2024-01-01T08:00:00Z,70\n"
        "P-1,2024-01-01T08:01:00Z,75\n"
        "P-1,2024-01-01T08:02:00Z,80\n"
        "P-2,2024-01-01T08:01:00Z,110\n",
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

    assert scoped["samples"].participant_id.tolist() == ["P-1", "P-1"]
    assert scoped["scope"]["participant_id"] == "P-1"
    assert scoped["samples"].value.tolist() == [75.0, 80.0]
    assert scoped["insights"]["report_stats"].iloc[0]["Valid records"] == 2
    evidence_table = scoped["sections"][0]["tables"][0][1]
    assert evidence_table.iloc[0]["Valid records"] == 2
    assert "user-designated participant ID P-1" in scoped["html"]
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
        "the supplied ID is a label; the evidence contains no participant identifiers"
        in scoped["html"]
    )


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
    evidence_table = scoped["sections"][0]["tables"][0][1]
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
    assert "report_daily_steps" in insights["report_figures"]
    assert "report_hr_timeline" not in insights["report_figures"]
    assert [section["title"] for section in sections] == [
        "Evidence overview",
        "Analysis parameters",
        "Recovered metrics",
        "Visual analysis",
        "Notable observations",
        "Method notes",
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
    assert {"report_hr_timeline", "report_daily_steps", "report_step_timeline"}.issubset(
        insights["report_figures"]
    )
    assert [section["title"] for section in sections] == [
        "Evidence overview",
        "Analysis parameters",
        "Recovered metrics",
        "Visual analysis",
        "Notable observations",
        "Method notes",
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
        assert sections[0]["title"] == "Evidence overview"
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


def test_conflicting_daily_totals_are_not_summed_or_plotted(tmp_path):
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
    assert "report_daily_steps" not in insights["report_figures"]
    assert "Conflicting daily step totals" in html
    assert insights["report_conflicts"]["daily_total_dates"] == 1


def test_missing_metric_does_not_create_empty_graph_or_placeholder(tmp_path):
    path = tmp_path / "heart_rate.csv"
    path.write_text("start_time,value_1\n2024-01-01T08:00:00Z,70\n", encoding="utf-8")
    case, outcome, samples, findings, profile = _analyze(path, tmp_path)

    html, _, sections, insights = _render(case, outcome, samples, findings, profile)

    assert insights["report_figures"] == []
    assert "Visual analysis" not in html
    assert "Not available for this evidence" not in html
    assert [section["title"] for section in sections] == [
        "Evidence overview",
        "Analysis parameters",
        "Recovered metrics",
        "Notable observations",
        "Method notes",
    ]
