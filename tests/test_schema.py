import pytest
import pandas as pd

from smartwatch_fw.schema import Result, epoch_to_utc
from smartwatch_fw.timeutil import TimestampAmbiguousError, decode_timestamps


def test_epoch_to_utc_uses_declared_apple_cocoa_epoch():
    decoded = epoch_to_utc([725760000], declared_epoch="apple_cocoa")

    assert decoded.iloc[0] == pd.Timestamp("2024-01-01T00:00:00Z")


def test_numeric_epoch_without_context_is_not_guessed_when_ambiguous():
    decision = decode_timestamps([1073001600, 1073001660])

    assert decision.ambiguous
    assert decision.values.isna().all()
    assert decision.rejected["timestamp_ambiguous"] == 2


def test_legacy_timestamp_wrapper_does_not_silently_discard_ambiguity():
    with pytest.raises(TimestampAmbiguousError, match="epoch is ambiguous"):
        epoch_to_utc([1073001600, 1073001660])


def test_result_frames_keep_normalized_schema():
    result = Result()
    result.s(
        "2024-01-01T00:00:00Z",
        "heart_rate",
        72,
        artifact="health.csv",
        vendor="test",
    )

    samples, findings = result.frames()

    assert samples[["metric", "value", "artifact"]].to_dict("records") == [
        {"metric": "heart_rate", "value": 72.0, "artifact": "health.csv"}
    ]
    assert list(findings.columns) == [
        "category",
        "key",
        "value",
        "surface",
        "artifact",
        "vendor",
        "confidence",
    ]