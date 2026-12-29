"""Conservative wearer-centric summaries derived only from normalized samples.

The output distinguishes descriptive metrics from behavioural interpretations.
No medical diagnosis or identity attribution is attempted.
"""
from __future__ import annotations
import numpy as np
import pandas as pd


DEDUPLICATION_RULE = "Same ts, metric, value, device and participant identifier"
ROBUST_OUTLIER_SCALE = 0.6745
ROBUST_OUTLIER_THRESHOLD = 4.0
GAP_MIN_SECONDS = 1800.0
GAP_MEDIAN_FACTOR = 3.0
PLAUSIBILITY_LIMITS = {
    "heart_rate": (25.0, 230.0, "bpm"),
    "steps": (0.0, 1000.0, "steps per interval"),
    "steps_daily": (0.0, 100000.0, "steps/day"),
    "spo2": (0.0, 100.0, "%"),
    "sleep_duration": (0.0, 24.0, "hours"),
}


def build_report_headline(S: pd.DataFrame, prof: dict, *, scope: dict | None = None) -> dict:
    """Build an evidence-based overall headline from the samples in the report scope."""
    if S is None or S.empty:
        if scope:
            headline = (
                "No timestamped samples fall within the selected window"
                f" for {scope['participant_text']}."
            )
        else:
            headline = "No human-related samples were recovered."
        return {
            "status": "NO_HUMAN_METRICS",
            "headline": headline,
            "detail": "No activity or behaviour has been inferred.",
        }

    frame = S.copy()
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True, errors="coerce")
    frame = frame.dropna(subset=["ts"])
    if len(frame):
        span_seconds = max(
            (frame["ts"].max() - frame["ts"].min()).total_seconds(),
            0.0,
        )
        intervals = (
            frame.sort_values("ts")["ts"].drop_duplicates().diff()
            .dt.total_seconds()
            .dropna()
        )
        intervals = intervals[intervals > 0]
        median_seconds = (
            float(intervals.median()) if len(intervals) else 0.0
        )
    else:
        span_seconds = 0.0
        median_seconds = 0.0

    sample_count = len(frame)
    metric_count = int(frame["metric"].nunique()) if "metric" in frame else 0
    span_minutes = span_seconds / 60.0
    interval_text = (
        f"median interval {median_seconds:.1f} second(s)"
        if 0 < median_seconds < 60
        else f"median interval {median_seconds / 60.0:.1f} minute(s)"
        if median_seconds
        else "no repeated sampling interval"
    )
    span_text = (
        f"{span_minutes:.1f} minute(s)"
        if span_seconds < 3600
        else f"{span_seconds / 3600.0:.1f} hour(s)"
    )
    metric_text = f"{metric_count} metric(s)"
    scope_text = ""
    if scope:
        scope_text = f" in the selected window for {scope['participant_text']}"

    metrics = prof.get("metrics", {}) if isinstance(prof, dict) else {}
    claims = prof.get("claims", []) if isinstance(prof, dict) else []
    if claims and metrics:
        metric_names = sorted(str(metric) for metric in frame["metric"].dropna().unique())
        headline = (
            f"Human-related metrics recovered{scope_text}: {', '.join(metric_names)} "
            f"({sample_count:,} samples, {metric_count} metric(s), "
            f"{interval_text}, {span_text} span)."
        )
        status = "HUMAN_METRICS_AVAILABLE"
        detail = (
            "Observations below carry a basis and confidence; items marked "
            "'not assessed' were NOT concluded."
        )
    else:
        headline = (
            f"{sample_count:,} sample(s){scope_text} across {span_text} "
            f"with {interval_text} and {metric_text}. "
            "The window is too short for trend or behavioural conclusions."
        )
        status = "INSUFFICIENT_DATA"
        detail = "No activity or behaviour has been inferred."

    return {
        "status": status,
        "headline": headline,
        "detail": detail,
    }


def _empty():
    return {"metrics": {}, "claims": [], "not_assessed": ["No activity or behaviour has been inferred: no supported human-related samples were recovered."],
            "quality": pd.DataFrame(columns=["metric","surface","samples","first","last","coverage_%"]),
            "hourly": pd.DataFrame(columns=["hour"]), "anomalies": pd.DataFrame(columns=["time","bpm","robust_z"])}


def build_profile(S: pd.DataFrame, F: pd.DataFrame | None = None, tz: str = "UTC") -> dict:
    """Build transparent metrics from samples (columns: ts, metric, value, surface...)."""
    out=_empty()
    if S is None or S.empty or not {"ts","metric","value"}.issubset(S.columns): return out
    d=S.copy()
    d["ts"]=pd.to_datetime(d["ts"],utc=True,errors="coerce")
    d["value"]=pd.to_numeric(d["value"],errors="coerce")
    d=d.dropna(subset=["ts","metric","value"])
    d=d[d.metric.isin(["heart_rate","steps","steps_daily","battery","spo2","distance","calories","sleep_duration"])].copy()
    if d.empty: return out
    d["local"]=d.ts.dt.tz_convert(tz); d["day"]=d.local.dt.date; d["hour"]=d.local.dt.hour
    # Data quality is reported per metric/source, including observed time coverage.
    span=max((d.ts.max()-d.ts.min()).total_seconds(),1)
    q=[]
    for (metric,surface),g in d.groupby(["metric","surface" if "surface" in d else "metric"],dropna=False):
        q.append({"metric":metric,"surface":surface,"samples":len(g),"first":g.ts.min(),"last":g.ts.max(),"coverage_%":round(min(100,100*(g.ts.max()-g.ts.min()).total_seconds()/span),1)})
    out["quality"]=pd.DataFrame(q)
    metrics={}; claims=[]; not_assessed=[]
    hr=d[d.metric=="heart_rate"].sort_values("ts")
    st=d[d.metric=="steps"].sort_values("ts")
    daily_st=d[d.metric=="steps_daily"].sort_values("ts")
    spo2=d[d.metric=="spo2"].sort_values("ts")
    sleep=d[d.metric=="sleep_duration"].sort_values("ts")
    if len(hr):
        metrics["avg_hr"]=int(round(hr.value.mean()))
        # Resting-HR proxy: lower decile of hourly means, not a clinical resting-HR determination.
        hourly_hr=hr.set_index("local").value.resample("1h").mean().dropna()
        if len(hourly_hr)>=6:
            metrics["resting_hr"]=int(round(hourly_hr.quantile(.10)))
            claims.append({"statement":f"Lower-range hourly heart-rate average: approximately {metrics['resting_hr']} bpm.","basis":f"10th percentile of {len(hourly_hr)} hourly mean heart-rate observations; this is a descriptive proxy, not a clinical resting-heart-rate measurement.","confidence":.55})
        else: not_assessed.append("Resting heart-rate proxy NOT assessed: fewer than six hourly heart-rate means.")
        # Robust outliers, retained as observations rather than medical events.
        med=float(hr.value.median()); mad=float((hr.value-med).abs().median())
        if mad>0:
            z=ROBUST_OUTLIER_SCALE*(hr.value-med)/mad; a=hr.loc[z.abs()>ROBUST_OUTLIER_THRESHOLD,["ts","value"]].copy(); a["robust_z"]=z[z.abs()>ROBUST_OUTLIER_THRESHOLD].round(2).values
            a=a.rename(columns={"ts":"time","value":"bpm"}); out["anomalies"]=a.head(100).reset_index(drop=True)
    else: not_assessed.append("Heart-rate-derived indicators NOT assessed: no heart-rate samples were recovered.")
    if len(spo2):
        metrics["avg_spo2"] = round(float(spo2.value.mean()), 1)
        claims.append({
            "statement": f"Mean recorded SpO2 reading: {metrics['avg_spo2']:.1f}%.",
            "basis": f"Arithmetic mean of {len(spo2)} supplied SpO2 observations; descriptive only, not a medical assessment.",
            "confidence": .8,
        })
    else:
        not_assessed.append("SpO2 summary NOT assessed: no SpO2 samples were recovered.")
    if len(st) or len(daily_st):
        # A day is treated as wear-confirmed only when HR is present across >=10 distinct hours.
        hr_hours=hr.assign(day=hr.local.dt.date,hour=hr.local.dt.hour).groupby("day").hour.nunique() if len(hr) else pd.Series(dtype=int)
        interval_daily=st.groupby("day").value.sum()
        aggregate_daily=daily_st.groupby("day").value.sum()
        daily=interval_daily.combine_first(aggregate_daily)
        if len(daily):
            metrics["avg_recorded_daily_steps"] = int(round(daily.mean()))
            claims.append({
                "statement": (
                    "Mean of recorded daily step totals: "
                    f"{metrics['avg_recorded_daily_steps']:,} steps per day."
                ),
                "basis": (
                    f"Mean of {len(daily)} date(s) with recorded step data; "
                    "dates without samples are excluded and full-day coverage is not established."
                ),
                "confidence": .7,
            })
        worn_days=[day for day in daily.index if hr_hours.get(day,0)>=10]
        if worn_days:
            metrics["avg_daily_steps"]=int(round(daily.loc[worn_days].mean()))
            claims.append({"statement":f"Average recorded steps on {len(worn_days)} wear-confirmed day(s): {metrics['avg_daily_steps']:,} per day.","basis":"Daily step totals restricted to days with heart-rate observations in at least 10 distinct hours.","confidence":.75})
        else:
            not_assessed.append("Average daily steps on wear-confirmed days NOT assessed: no day had heart-rate observations in at least 10 distinct hours.")
        hourly_steps=st.groupby("hour").value.sum()
        if len(hourly_steps):
            metrics["peak_hour"]=int(hourly_steps.idxmax())
            claims.append({"statement":f"Highest recorded step volume occurred during hour {metrics['peak_hour']:02d}:00–{metrics['peak_hour']+1:02d}:00.","basis":"Sum of recorded step values grouped by local hour; reflects recorded samples only.","confidence":.6})
        elif len(daily_st):
            not_assessed.append("Peak movement hour NOT assessed: daily step totals have no sub-day timestamps.")
    else: not_assessed.append("Step-based activity indicators NOT assessed: no step samples were recovered.")
    if len(sleep):
        metrics["avg_recorded_sleep_session_hours"] = round(
            float(sleep.value.mean()), 2
        )
        claims.append({
            "statement": (
                "Mean recorded sleep-session interval: "
                f"{metrics['avg_recorded_sleep_session_hours']:.2f} hours."
            ),
            "basis": (
                f"Mean duration of {len(sleep)} supplied sleep-session intervals; "
                "session duration does not establish sleep quality or stages."
            ),
            "confidence": .8,
        })
    metrics["days_covered"]=int(d.day.nunique())
    not_assessed.append(
        "Sleep quality, stages, rest onset and daily routine NOT assessed; "
        "recorded session intervals do not establish these behaviours."
        if len(sleep)
        else "Sleep, rest onset and daily routine NOT assessed; recording gaps cannot distinguish sleep, non-wear, battery loss or missing synchronisation."
    )
    out["metrics"]=metrics; out["claims"]=claims; out["not_assessed"]=not_assessed
    # Hourly table consumed by dashboard charts.
    parts=[]
    for metric,g in d.groupby("metric"):
        if metric in ("heart_rate","steps"):
            x=g.groupby("hour").value.mean().rename(metric)
            parts.append(x)
    if parts: out["hourly"]=pd.concat(parts,axis=1).reset_index().rename(columns={"index":"hour"})
    return out
