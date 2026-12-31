import json

import pandas as pd

from smartwatch_fw import Analyzer, Case
from smartwatch_fw.insights import build_insights


def _analyze(path, tmp_path):
    case = Case(path.stem, "test", "ingestion test", tmp_path / "cases")
    return Analyzer(case, "cloud", "UTC").run([path])


def test_apple_health_xml_attributes_are_normalized(tmp_path):
    path = tmp_path / "export.xml"
    path.write_text(
        """<?xml version="1.0"?>
<HealthData>
  <Record type="HKQuantityTypeIdentifierHeartRate" sourceName="Apple Watch"
          unit="count/min" value="72" startDate="2024-01-01 08:00:00 +0530"
          endDate="2024-01-01 08:00:05 +0530"/>
  <Record type="HKQuantityTypeIdentifierStepCount" sourceName="Apple Watch"
          unit="count" value="40" startDate="2024-01-01 08:01:00 +0530"
          endDate="2024-01-01 08:02:00 +0530"/>
</HealthData>""",
        encoding="utf-8",
    )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.metric.tolist() == ["heart_rate", "steps"]
    assert samples.value.tolist() == [72.0, 40.0]
    assert samples.ts.iloc[0].isoformat() == "2024-01-01T02:30:00+00:00"


def test_unmapped_apple_health_records_are_not_reported_as_empty(tmp_path):
    path = tmp_path / "export.xml"
    path.write_text(
        """<?xml version="1.0"?>
<HealthData>
  <Record type="HKCategoryTypeIdentifierSleepAnalysis" sourceName="Apple Watch"
          value="1" startDate="2024-01-01 22:00:00 +0000"
          endDate="2024-01-01 23:00:00 +0000"/>
</HealthData>""",
        encoding="utf-8",
    )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert samples.empty
    assert outcome["determinations"][0]["status"] == "PROPRIETARY_UNDECODED"
    assert "may contain health records" in outcome["determinations"][0]["cannot_conclude"][0]


def test_fitbit_takeout_nested_heart_rate_is_normalized(tmp_path):
    path = tmp_path / "heart_rate-2024-01-01.json"
    path.write_text(
        json.dumps([
            {
                "dateTime": "2024-01-01T08:00:00Z",
                "value": {"bpm": 72, "confidence": 3},
            }
        ]),
        encoding="utf-8",
    )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert len(samples) == 1
    assert samples.iloc[0].metric == "heart_rate"
    assert samples.iloc[0].value == 72
    assert samples.iloc[0].vendor == "fitbit-takeout"


def test_fitbit_takeout_step_records_are_normalized(tmp_path):
    path = tmp_path / "steps-2024-01-01.json"
    path.write_text(
        json.dumps([
            {"dateTime": "2024-01-01T08:00:00Z", "value": 450},
        ]),
        encoding="utf-8",
    )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert len(samples) == 1
    assert samples.iloc[0].metric == "steps"
    assert samples.iloc[0].value == 450
    assert samples.iloc[0].vendor == "fitbit-takeout"


def test_xlsx_health_metrics_are_parsed_from_supported_columns(tmp_path):
    path = tmp_path / "health_export.xlsx"
    with pd.ExcelWriter(path, engine="openpyxl") as writer:
        pd.DataFrame(
            {
                "timestamp": ["2024-01-01T08:00:00Z"],
                "heart_rate": [72],
                "steps": [15],
            }
        ).to_excel(writer, sheet_name="Daily data", index=False)

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["kind"] == "xlsx"
    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.metric.tolist() == ["heart_rate", "steps"]
    assert samples.value.tolist() == [72.0, 15.0]
    assert set(samples.vendor) == {"xlsx:Daily data"}


def test_daily_step_csv_survives_sanity_filter_and_reaches_dashboard(tmp_path):
    path = tmp_path / "dailyActivity_merged.csv"
    path.write_text(
        "Id,ActivityDate,TotalSteps\n"
        "1,4/12/2016,10500\n"
        "1,4/13/2016,8200\n",
        encoding="utf-8",
    )

    outcome, samples, findings, profile = _analyze(path, tmp_path)
    dashboard = build_insights(samples, findings, profile, "UTC")

    assert outcome["sanity"]["implausible_samples_removed"] == 0
    assert outcome["overall"]["status"] == "HUMAN_METRICS_AVAILABLE"
    assert samples.metric.tolist() == ["steps_daily", "steps_daily"]
    assert profile["metrics"]["avg_recorded_daily_steps"] == 9350
    assert dashboard["daily"]["Steps"].tolist() == [10500, 8200]
    assert dashboard["daily"]["Active from"].tolist() == ["–", "–"]
    assert "peak_hour" not in profile["metrics"]
    assert not dashboard["behaviour"]["Behaviour"].eq("Peak movement hour").any()
    assert ("Avg recorded daily steps", "9,350") in dashboard["kpis"]


def test_tab_separated_health_export_is_classified_by_content(tmp_path):
    from smartwatch_fw import engines

    path = tmp_path / "health-export.txt"
    path.write_text(
        "timestamp\theart_rate\tsteps\n"
        "2024-01-01T08:00:00Z\t72\t10\n",
        encoding="utf-8",
    )

    assert engines.sniff(path)["kind"] == "tsv"
    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["kind"] == "tsv"
    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.metric.tolist() == ["heart_rate", "steps"]
    assert samples.value.tolist() == [72.0, 10.0]
    assert set(samples.vendor) == {"tsv"}


def test_zip_member_with_tabular_health_data_uses_tsv_parser(tmp_path):
    import zipfile

    path = tmp_path / "health-export.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "export.tsv",
            "timestamp\tspo2\n2024-01-01T08:00:00Z\t98\n",
        )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert any(
        item["kind"] == "tsv" and item["status"] == "DATA_EXTRACTED"
        for item in outcome["determinations"]
    )
    assert samples.metric.tolist() == ["spo2"]
    assert samples.value.tolist() == [98.0]


def test_hw_ble_log_pairs_previous_and_bond_states_without_device_identity(
    tmp_path,
):
    from smartwatch_fw import engines

    path = tmp_path / "renamed-device-log.txt"
    path.write_text(
        "2025-02-06 16:22:45.426 D/Ble: previous state: 10 "
        "device=Watch X address=AA:BB:CC:DD:EE:FF\n"
        "2025-02-06 16:22:45.430 D/Ble: bond state: 11\n"
        "2025-02-06 16:22:46.100 D/Ble: previous state: 11\n"
        "D/Ble: bond state: 12\n",
        encoding="utf-8",
    )

    assert engines.sniff(path)["kind"] == "hw_ble_log"
    outcome, samples, findings, _ = _analyze(path, tmp_path)
    events = findings[findings.category == "bluetooth_bond_state_change"]

    assert outcome["determinations"][0]["kind"] == "hw_ble_log"
    assert outcome["determinations"][0]["status"] == "METADATA_EXTRACTED"
    assert outcome["determinations"][0]["samples"] == 0
    assert samples.empty
    assert events.key.tolist() == [
        "2025-02-06 16:22:45.430",
        "2025-02-06 16:22:46.100",
    ]
    assert all("event_type=bond_state_change" in value for value in events.value)
    assert "previous_state=10 (none)" in events.value.iloc[0]
    assert "new_state=11 (bonding)" in events.value.iloc[0]
    assert "previous_state=11 (bonding)" in events.value.iloc[1]
    assert "new_state=12 (bonded)" in events.value.iloc[1]
    assert "source_lines=1,2" in events.value.iloc[0]
    assert "source_lines=3,4" in events.value.iloc[1]
    assert all("device-local; timezone/offset not recorded" in value for value in events.value)
    assert "AA:BB:CC:DD:EE:FF" not in " ".join(events.value)
    assert "Watch X" not in " ".join(events.value)


def test_tcx_nested_heart_rate_is_normalized(tmp_path):
    path = tmp_path / "activity.tcx"
    path.write_text(
        """<?xml version="1.0"?>
<TrainingCenterDatabase>
  <Activities><Activity><Lap><Track><Trackpoint>
    <Time>2024-01-01T08:00:00Z</Time>
    <HeartRateBpm><Value>72</Value></HeartRateBpm>
  </Trackpoint></Track></Lap></Activity></Activities>
</TrainingCenterDatabase>""",
        encoding="utf-8",
    )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.iloc[0].metric == "heart_rate"
    assert samples.iloc[0].value == 72


def test_gpx_extension_heart_rate_is_normalized(tmp_path):
    path = tmp_path / "activity.gpx"
    path.write_text(
        """<?xml version="1.0"?>
<gpx xmlns="http://www.topografix.com/GPX/1/1"
     xmlns:gpxtpx="http://www.garmin.com/xmlschemas/TrackPointExtension/v1">
  <trk><trkseg><trkpt lat="51.0" lon="-1.0">
    <time>2024-01-01T08:00:00Z</time>
    <extensions><gpxtpx:TrackPointExtension><gpxtpx:hr>72</gpxtpx:hr>
    </gpxtpx:TrackPointExtension></extensions>
  </trkpt></trkseg></trk>
</gpx>""",
        encoding="utf-8",
    )

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.iloc[0].metric == "heart_rate"
    assert samples.iloc[0].value == 72


def test_fit_without_decoder_is_not_reported_as_empty(tmp_path):
    path = tmp_path / "activity.fit"
    path.write_bytes(b"\x0e\x20\x01\x00\x01\x00\x00\x00.FIT\x00\x00")

    outcome, samples, _, _ = _analyze(path, tmp_path)

    assert samples.empty
    assert outcome["determinations"][0]["status"] == "PROPRIETARY_UNDECODED"
    assert "no FIT decoder is installed" in outcome["determinations"][0]["headline"]


def test_unrecognized_file_does_not_stop_later_evidence_analysis(tmp_path):
    unknown = tmp_path / "unknown.bin"
    unknown.write_bytes(b"unrecognized input")
    csv_path = tmp_path / "heart_rate.csv"
    csv_path.write_text(
        "timestamp,heart_rate\n2024-01-01T08:00:00Z,72\n",
        encoding="utf-8",
    )
    case = Case("mixed-inputs", "test", "ingestion test", tmp_path / "cases")

    outcome, samples, _, _ = Analyzer(case, "other", "UTC").run([unknown, csv_path])

    assert [item["artifact"] for item in outcome["determinations"]] == [
        "unknown.bin",
        "heart_rate.csv",
    ]
    assert samples.metric.tolist() == ["heart_rate"]
    assert samples.value.tolist() == [72.0]
