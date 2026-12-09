import pandas as pd
import pytest

from smartwatch_fw.schema import epoch_to_utc
from smartwatch_fw.timeutil import decode_timestamps


@pytest.mark.parametrize(
    ("epoch", "value"),
    [
        ("unix_s", 1704067200),
        ("unix_ms", 1704067200000),
        ("unix_us", 1704067200000000),
        ("unix_ns", 1704067200000000000),
        ("apple_cocoa", 725760000),
        ("webkit", 13348540800000000),
        ("filetime", 133485408000000000),
        ("dotnet_ticks", 638396640000000000),
        ("excel_serial", 45292),
        ("garmin_fit", 1073001600),
        ("hfs_plus", 3786912000),
        ("btsnoop", 63872323200000000),
    ],
)
def test_declared_epoch_decodes_known_timestamp(epoch, value):
    result = decode_timestamps([value], declared_epoch=epoch)

    assert result.epoch_kind == epoch
    assert result.tz_source == "declared"
    assert result.confidence == 0.95
    assert result.values.iloc[0] == pd.Timestamp("2024-01-01T00:00:00Z")
    assert result.rejected == {}


def test_apple_cocoa_epoch_no_longer_looks_like_unix_1993():
    result = decode_timestamps([725760000], declared_epoch="apple_cocoa")

    assert result.values.iloc[0] == pd.Timestamp("2024-01-01T00:00:00Z")
    assert epoch_to_utc([725760000], declared_epoch="apple_cocoa").iloc[0] == result.values.iloc[0]


def test_competing_numeric_epochs_are_reported_as_ambiguous():
    result = decode_timestamps([1073001600, 1073001660])

    assert result.ambiguous
    assert result.values.isna().all()
    assert result.rejected == {"timestamp_ambiguous": 2}
    assert {candidate["epoch_kind"] for candidate in result.candidates[:2]} == {
        "unix_s",
        "garmin_fit",
    }


def test_locale_dates_without_order_evidence_are_not_guessed():
    result = decode_timestamps(["04/05/2024 01:02:03 AM"])

    assert result.ambiguous
    assert result.values.isna().all()
    assert result.rejected == {"timestamp_ambiguous": 1}


def test_day_first_locale_order_is_inferred_from_column_values():
    result = decode_timestamps(["13/04/2024 01:02:03", "14/04/2024 01:03:03"])

    assert result.epoch_kind == "locale"
    assert result.values.iloc[0] == pd.Timestamp("2024-04-13T01:02:03Z")
    assert result.tz_source == "local_naive"


def test_iso_offset_and_declared_timezone_are_preserved():
    offset = decode_timestamps(["2024-01-01T08:00:00+05:30"])
    localized = decode_timestamps(
        ["2024-01-01 08:00:00"], timezone_name="Asia/Kolkata"
    )

    assert offset.values.iloc[0] == pd.Timestamp("2024-01-01T02:30:00Z")
    assert offset.tz_source == "declared"
    assert localized.values.iloc[0] == pd.Timestamp("2024-01-01T02:30:00Z")
    assert localized.tz_source == "declared"


def test_out_of_window_values_are_counted_not_silently_discarded():
    result = decode_timestamps([0, 1704067200], declared_epoch="unix_s")

    assert result.values.isna().tolist() == [True, False]
    assert result.rejected == {"outside_plausible_window": 1}
