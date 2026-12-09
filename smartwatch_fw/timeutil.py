"""Timestamp interpretation for wearable evidence.

Automatic numeric-epoch selection is deliberately conservative: if multiple
epochs fit the evidence similarly, values are withheld and the ambiguity is
returned for an examiner rather than silently guessed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd


_EPOCH_ALIASES = {
    "unix_s": "unix_s",
    "unix_seconds": "unix_s",
    "unix_ms": "unix_ms",
    "unix_milliseconds": "unix_ms",
    "unix_us": "unix_us",
    "unix_microseconds": "unix_us",
    "unix_ns": "unix_ns",
    "unix_nanoseconds": "unix_ns",
    "apple_cocoa": "apple_cocoa",
    "cocoa": "apple_cocoa",
    "core_data": "apple_cocoa",
    "webkit": "webkit",
    "filetime": "filetime",
    "windows_filetime": "filetime",
    "dotnet_ticks": "dotnet_ticks",
    "excel_serial": "excel_serial",
    "garmin_fit": "garmin_fit",
    "fit": "garmin_fit",
    "hfs_plus": "hfs_plus",
    "btsnoop": "btsnoop",
    "btsnoop_us_since_year0": "btsnoop",
    "iso8601": "iso8601",
    "iso8601_with_offset": "iso8601",
    "locale": "locale",
    "us_datetime_ampm": "locale",
}

_NUMERIC_EPOCHS = (
    "unix_s",
    "unix_ms",
    "unix_us",
    "unix_ns",
    "apple_cocoa",
    "webkit",
    "filetime",
    "dotnet_ticks",
    "excel_serial",
    "garmin_fit",
    "hfs_plus",
    "btsnoop",
)

_DOTNET_UNIX_TICKS = 621355968000000000
_FILETIME_UNIX_TICKS = 116444736000000000
_WEBKIT_UNIX_MICROSECONDS = 11644473600000000
_BTSNOOP_EPOCH_MICROSECONDS = 0x00DCDDB30F2F8000


class TimestampAmbiguousError(ValueError):
    """Raised when callers request plain timestamps for an ambiguous column."""


@dataclass
class TimestampInterpretation:
    """Decoded timestamps plus enough provenance to audit the decision."""

    values: pd.Series
    originals: pd.Series
    epoch_kind: str | None
    tz_source: str
    confidence: float
    ambiguous: bool = False
    candidates: list[dict[str, Any]] = field(default_factory=list)
    rejected: dict[str, int] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)


def _empty_result(originals: pd.Series, epoch: str | None, tz_source: str,
                  reason: str, evidence: list[str]) -> TimestampInterpretation:
    values = pd.Series(pd.NaT, index=originals.index, dtype="datetime64[ns, UTC]")
    return TimestampInterpretation(
        values=values,
        originals=originals,
        epoch_kind=epoch,
        tz_source=tz_source,
        confidence=0.0,
        ambiguous=reason == "timestamp_ambiguous",
        rejected={reason: int(originals.notna().sum())},
        evidence=evidence,
    )


def _numeric_epoch(values: pd.Series, epoch: str) -> pd.Series:
    numeric = pd.to_numeric(values, errors="coerce")
    if epoch in ("unix_s", "unix_ms", "unix_us", "unix_ns"):
        unit = {"unix_s": "s", "unix_ms": "ms", "unix_us": "us", "unix_ns": "ns"}[epoch]
        return pd.to_datetime(numeric, unit=unit, utc=True, errors="coerce")
    if epoch == "apple_cocoa":
        return pd.to_datetime(numeric, unit="s", origin="2001-01-01", utc=True, errors="coerce")
    if epoch == "webkit":
        return pd.to_datetime(
            numeric - _WEBKIT_UNIX_MICROSECONDS,
            unit="us",
            utc=True,
            errors="coerce",
        )
    if epoch == "filetime":
        return pd.to_datetime(
            (numeric - _FILETIME_UNIX_TICKS) * 100,
            unit="ns",
            utc=True,
            errors="coerce",
        )
    if epoch == "dotnet_ticks":
        return pd.to_datetime(
            (numeric - _DOTNET_UNIX_TICKS) * 100,
            unit="ns",
            utc=True,
            errors="coerce",
        )
    if epoch == "excel_serial":
        return pd.to_datetime(numeric, unit="D", origin="1899-12-30", utc=True, errors="coerce")
    if epoch == "garmin_fit":
        return pd.to_datetime(numeric, unit="s", origin="1989-12-31", utc=True, errors="coerce")
    if epoch == "hfs_plus":
        return pd.to_datetime(numeric, unit="s", origin="1904-01-01", utc=True, errors="coerce")
    if epoch == "btsnoop":
        return pd.to_datetime(
            numeric - _BTSNOOP_EPOCH_MICROSECONDS,
            unit="us",
            utc=True,
            errors="coerce",
        )
    raise ValueError(f"Unsupported timestamp epoch: {epoch}")


def _plausibility(values: pd.Series, lower: pd.Timestamp, upper: pd.Timestamp) -> dict[str, Any]:
    valid = values.dropna()
    if valid.empty:
        return {"plausible_share": 0.0, "monotonic_share": 0.0, "cadence_share": 0.0, "score": 0.0}
    within = valid.between(lower, upper)
    plausible_share = float(within.mean())
    in_window = values[values.between(lower, upper)].dropna()
    deltas = in_window.diff().dropna().dt.total_seconds()
    monotonic_share = float((deltas >= 0).mean()) if len(deltas) else 1.0
    positive = deltas[deltas > 0]
    cadence_share = float((positive <= 7 * 86400).mean()) if len(positive) else 0.0
    score = 0.75 * plausible_share + 0.15 * monotonic_share + 0.10 * cadence_share
    return {
        "plausible_share": plausible_share,
        "monotonic_share": monotonic_share,
        "cadence_share": cadence_share,
        "score": score,
    }


def _parse_strings(
    originals: pd.Series,
    timezone_name: str | None,
    lower: pd.Timestamp,
    upper: pd.Timestamp,
) -> TimestampInterpretation:
    text = originals.astype("string").str.strip()
    nonnull = text.dropna()
    slash_dates = nonnull.str.match(r"^\d{1,2}/\d{1,2}/\d{4}(?:\s|$)")
    day_first: bool | None = None
    evidence: list[str] = []
    if slash_dates.any():
        parts = nonnull[slash_dates].str.extract(r"^(\d{1,2})/(\d{1,2})/")
        first = pd.to_numeric(parts[0], errors="coerce")
        second = pd.to_numeric(parts[1], errors="coerce")
        if (first > 12).any():
            day_first = True
            evidence.append("A first date field greater than 12 establishes day-first order.")
        elif (second > 12).any():
            day_first = False
            evidence.append("A second date field greater than 12 establishes month-first order.")
        else:
            return _empty_result(
                originals,
                "locale",
                "local_naive",
                "timestamp_ambiguous",
                ["Slash-separated dates permit both day-first and month-first interpretations."],
            )

    compact = text.str.fullmatch(r"\d{14}", na=False)
    if compact.any():
        evidence.append("Compact timestamps matched YYYYMMDDhhmmss.")

    offset_text = text.str.contains(r"(?:Z|[+-]\d{2}:?\d{2})$", case=False, na=False)
    tz_source = "declared" if offset_text[originals.notna()].all() else "local_naive"
    try:
        decoded = pd.to_datetime(text, format="mixed", dayfirst=bool(day_first), utc=True, errors="coerce")
        if compact.any():
            decoded.loc[compact] = pd.to_datetime(
                text.loc[compact], format="%Y%m%d%H%M%S", utc=True, errors="coerce"
            )
        if timezone_name and tz_source == "local_naive":
            naive_mask = ~offset_text & text.notna()
            naive = pd.to_datetime(
                text.loc[naive_mask],
                format="mixed",
                dayfirst=bool(day_first),
                errors="coerce",
            )
            naive.loc[compact.loc[naive_mask]] = pd.to_datetime(
                text.loc[naive_mask & compact],
                format="%Y%m%d%H%M%S",
                errors="coerce",
            )
            localized = naive.dt.tz_localize(
                timezone_name, ambiguous="NaT", nonexistent="NaT"
            ).dt.tz_convert("UTC")
            decoded.loc[naive_mask] = localized
            tz_source = "declared"
            evidence.append(f"Naive timestamps localized using declared timezone {timezone_name}.")
    except (TypeError, ValueError, OverflowError) as exc:
        return _empty_result(
            originals,
            "iso8601" if not slash_dates.any() else "locale",
            tz_source,
            "timestamp_unparseable",
            evidence + [f"Timestamp conversion error: {type(exc).__name__}."],
        )

    invalid = originals.notna() & decoded.isna()
    if decoded.notna().sum() == 0:
        return _empty_result(
            originals,
            "iso8601" if not slash_dates.any() else "locale",
            tz_source,
            "timestamp_unparseable",
            evidence + ["No non-null timestamp text matched supported ISO, locale, or compact formats."],
        )
    valid_window = decoded.between(lower, upper) & decoded.notna()
    out_of_window = decoded.notna() & ~valid_window
    decoded.loc[~valid_window] = pd.NaT
    rejected: dict[str, int] = {}
    if invalid.sum():
        rejected["timestamp_unparseable"] = int(invalid.sum())
    if out_of_window.sum():
        rejected["outside_plausible_window"] = int(out_of_window.sum())
    if not evidence:
        evidence.append("Parsed as an ISO-style date/time string.")
    return TimestampInterpretation(
        decoded,
        originals,
        "iso8601" if not slash_dates.any() else "locale",
        tz_source,
        0.95 if tz_source == "declared" else 0.7,
        candidates=[],
        rejected=rejected,
        evidence=evidence + [f"{int(valid_window.sum())} value(s) fall inside the configured plausible window."],
    )


def decode_timestamps(
    values: Any,
    *,
    declared_epoch: str | None = None,
    timezone_name: str | None = None,
    lower_bound: Any = "2000-01-01T00:00:00Z",
    now: Any | None = None,
) -> TimestampInterpretation:
    """Decode a column and return its selected epoch, provenance, and rejects.

    Numeric epochs are auto-selected only when one candidate is clearly
    superior. Supplying a declared epoch is preferred when the source format
    documents one.
    """
    originals = pd.Series(values).reset_index(drop=True)
    lower = pd.Timestamp(lower_bound)
    lower = lower.tz_localize("UTC") if lower.tzinfo is None else lower.tz_convert("UTC")
    upper_value = pd.Timestamp(now) if now is not None else pd.Timestamp(datetime.now(timezone.utc) + timedelta(days=1))
    upper = upper_value.tz_localize("UTC") if upper_value.tzinfo is None else upper_value.tz_convert("UTC")

    if declared_epoch is not None:
        epoch = _EPOCH_ALIASES.get(str(declared_epoch).strip().lower())
        if epoch is None:
            raise ValueError(f"Unknown declared timestamp epoch: {declared_epoch}")
    else:
        epoch = None

    numeric = pd.to_numeric(originals, errors="coerce")
    numeric_share = float(numeric.notna().mean()) if originals.notna().any() else 0.0
    if numeric_share < 0.8 or epoch in ("iso8601", "locale"):
        return _parse_strings(originals, timezone_name, lower, upper)

    if epoch:
        decoded = _numeric_epoch(numeric, epoch)
        tz_source = "declared"
        confidence = 0.95
        evidence = [f"Source context declared the {epoch} epoch."]
    else:
        scored: list[tuple[str, pd.Series, dict[str, Any]]] = []
        for candidate in _NUMERIC_EPOCHS:
            try:
                candidate_values = _numeric_epoch(numeric, candidate)
                scored.append((candidate, candidate_values, _plausibility(candidate_values, lower, upper)))
            except (OverflowError, ValueError, TypeError, pd.errors.OutOfBoundsDatetime):
                continue
        scored.sort(key=lambda item: item[2]["score"], reverse=True)
        candidates = [
            {"epoch_kind": name, **score}
            for name, _, score in scored
        ]
        if not scored or scored[0][2]["plausible_share"] < 0.95:
            return _empty_result(
                originals,
                None,
                "assumed_utc",
                "outside_plausible_window",
                ["No candidate epoch decoded at least 95% of values inside the plausible window."],
            )
        best = scored[0]
        if len(scored) > 1 and best[2]["score"] - scored[1][2]["score"] <= max(best[2]["score"] * 0.1, 0.01):
            return TimestampInterpretation(
                values=pd.Series(pd.NaT, index=originals.index, dtype="datetime64[ns, UTC]"),
                originals=originals,
                epoch_kind=None,
                tz_source="inferred",
                confidence=0.0,
                ambiguous=True,
                candidates=candidates,
                rejected={"timestamp_ambiguous": int(originals.notna().sum())},
                evidence=[
                    "Multiple candidate epochs fit the plausible window within 10%; no epoch was guessed."
                ],
            )
        epoch, decoded, score = best
        tz_source = "inferred"
        confidence = min(0.9, max(0.5, score["score"]))
        evidence = [
            f"{epoch} was the highest-scoring candidate.",
            f"plausible share={score['plausible_share']:.3f}, monotonic share={score['monotonic_share']:.3f}, cadence share={score['cadence_share']:.3f}.",
        ]
        candidates = candidates

    valid_window = decoded.between(lower, upper) & decoded.notna()
    out_of_window = decoded.notna() & ~valid_window
    invalid = originals.notna() & decoded.isna()
    decoded.loc[~valid_window] = pd.NaT
    rejected: dict[str, int] = {}
    if out_of_window.sum():
        rejected["outside_plausible_window"] = int(out_of_window.sum())
    if invalid.sum():
        rejected["timestamp_unparseable"] = int(invalid.sum())
    if epoch == "excel_serial":
        evidence.append("Excel serial days use the 1899-12-30 origin.")
    if timezone_name:
        evidence.append("Timezone name supplied; numeric epoch values represent absolute instants.")
    return TimestampInterpretation(
        values=decoded,
        originals=originals,
        epoch_kind=epoch,
        tz_source=tz_source,
        confidence=confidence,
        candidates=candidates if declared_epoch is None else [],
        rejected=rejected,
        evidence=evidence,
    )
