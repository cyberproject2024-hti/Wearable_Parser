"""Canonical evidence schema used by all smartwatch ingestion adapters.

Timestamps are stored in UTC.  Samples are observations, not conclusions;
behavioural interpretation belongs in profile.py and retains its basis.
Interval step samples use ``steps``; vendor daily aggregates use ``steps_daily``
so daily totals are never mistaken for minute-level activity.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable
import math
import pandas as pd
from .timeutil import TimestampAmbiguousError, decode_timestamps

SAMPLE_COLUMNS = ["ts", "metric", "value", "device", "surface", "artifact", "vendor", "confidence", "participant_id"]
FINDING_COLUMNS = ["category", "key", "value", "surface", "artifact", "vendor", "confidence"]


def epoch_to_utc(values: Any, declared_epoch: str | None = None) -> pd.Series:
    """Compatibility wrapper around the auditable timestamp interpretation engine.

    Ambiguous numeric values raise :class:`TimestampAmbiguousError` rather
    than becoming silent ``NaT`` values. Call :func:`decode_timestamps`
    directly when the caller needs the candidates and rejected-value details.
    """
    result = decode_timestamps(values, declared_epoch=declared_epoch)
    if result.ambiguous:
        candidates = ", ".join(
            candidate["epoch_kind"] for candidate in result.candidates[:2]
        )
        raise TimestampAmbiguousError(
            f"Timestamp epoch is ambiguous ({candidates or 'multiple interpretations'}); "
            "supply source context or inspect decode_timestamps() before use."
        )
    return result.values


def _confidence(value: Any) -> float:
    try:
        x = float(value)
        return min(1.0, max(0.0, x)) if math.isfinite(x) else 0.0
    except (TypeError, ValueError):
        return 0.0


@dataclass
class Result:
    """In-memory accumulator for normalized samples and descriptive findings."""
    samples: list[dict] = field(default_factory=list)
    findings: list[tuple] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    truncation_notes: list[str] = field(default_factory=list)

    def s(self, ts: Any, metric: str, value: Any, *, device="unknown", surface="other",
          artifact="unknown", vendor="unknown", conf=0.5, participant_id=None) -> None:
        t = pd.to_datetime(ts, utc=True, errors="coerce")
        try: v = float(value)
        except (TypeError, ValueError): return
        if pd.isna(t) or not math.isfinite(v): return
        subject = None if pd.isna(participant_id) else str(participant_id).strip()
        self.samples.append({"ts": t, "metric": str(metric), "value": v,
                             "device": str(device or "unknown"), "surface": str(surface),
                             "artifact": str(artifact), "vendor": str(vendor or "unknown"),
                             "confidence": _confidence(conf),
                             "participant_id": subject or None})

    def bulk(self, timestamps: Iterable, metric: str, values: Iterable, *, device="unknown",
             surface="other", artifact="unknown", vendor="unknown", conf=0.5,
             participant_ids: Iterable | None = None) -> None:
        ts = epoch_to_utc(timestamps) if pd.api.types.is_numeric_dtype(pd.Series(timestamps)) else pd.to_datetime(timestamps, utc=True, errors="coerce", format="mixed")
        vals = pd.to_numeric(pd.Series(values), errors="coerce")
        subjects = list(participant_ids) if participant_ids is not None else [None] * len(ts)
        if len(subjects) != len(ts):
            raise ValueError("Participant identifiers must match the timestamp count.")
        for t, v, subject in zip(ts, vals, subjects):
            self.s(t, metric, v, device=device, surface=surface, artifact=artifact,
                   vendor=vendor, conf=conf, participant_id=subject)

    def f(self, category: str, key: Any, value: Any, *, surface="other", artifact="unknown", vendor="unknown", conf=0.5) -> None:
        self.findings.append((str(category), str(key), str(value), str(surface), str(artifact), str(vendor), _confidence(conf)))

    def extend(self, other: "Result") -> None:
        self.samples.extend(other.samples); self.findings.extend(other.findings); self.notes.extend(other.notes)
        self.truncation_notes.extend(other.truncation_notes)

    def frames(self):
        s = pd.DataFrame(self.samples, columns=SAMPLE_COLUMNS)
        f = pd.DataFrame(self.findings, columns=FINDING_COLUMNS)
        if not s.empty:
            s["ts"] = pd.to_datetime(s["ts"], utc=True, errors="coerce")
            s = s.dropna(subset=["ts", "value"]).reset_index(drop=True)
        return s, f
