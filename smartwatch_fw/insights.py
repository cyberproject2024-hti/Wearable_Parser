"""Shared metric summaries and white-background figures for report renderers."""
import io
import matplotlib.dates as mdates
import numpy as np
import pandas as pd
from zoneinfo import ZoneInfo
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.colors import ListedColormap
from matplotlib.figure import Figure
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from .profile import GAP_MEDIAN_FACTOR, GAP_MIN_SECONDS

NAVY, STEEL, TEAL, AMBER, RED, INK, GRID = "#1F3A5F", "#5B7DB1", "#2A7F8E", "#B7791F", "#8C2F39", "#4A5568", "#E3E8F0"
PERIODS = ["Night 00-06", "Morning 06-12", "Afternoon 12-18", "Evening 18-24"]
METRIC_LABELS = {
    "heart_rate": ("Heart rate", "bpm"),
    "steps": ("Steps (interval records)", "steps"),
    "steps_daily": ("Steps (daily totals)", "steps/day"),
    "spo2": ("SpO2", "%"),
    "distance": ("Distance", ""),
    "calories": ("Calories", ""),
    "battery": ("Battery", "%"),
    "sleep_duration": ("Sleep duration", "hours"),
    "hrv": ("Heart-rate variability", "ms"),
    "skin_temp": ("Skin temperature", "°C"),
}


def choose_granularity(span_hours: float) -> str:
    """Choose report chart granularity once, from measured capture span."""
    span = max(float(span_hours or 0.0), 0.0)
    if span < 1.0:
        return "raw samples"
    if span < 48.0:
        return "hourly"
    if span < 14.0 * 24.0:
        return "daily"
    if span < 90.0 * 24.0:
        return "weekly"
    return "monthly"


def _gap_limit(interval_seconds: float) -> float:
    return max(GAP_MIN_SECONDS, GAP_MEDIAN_FACTOR * interval_seconds)


def _format_interval(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} second(s)"
    return f"{seconds / 60.0:.1f} minute(s)"
HUMAN_METRICS = {
    "heart_rate", "steps", "steps_daily", "spo2", "distance", "calories",
    "sleep_duration", "hrv", "skin_temp",
}
DEVICE_METRICS = {"battery"}
hh = lambda x: f"{int(x):02d}:{int((x % 1) * 60):02d}"
hm = lambda t: t.hour + t.minute / 60

def _style(ax, title):
    ax.set_facecolor("white")
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    for s in ("left", "bottom"): ax.spines[s].set_color("#9AA5B5")
    ax.grid(axis="y", color=GRID, lw=.6); ax.set_axisbelow(True); ax.tick_params(labelsize=7, colors=INK)
    ax.set_title(title, fontsize=9, color=NAVY, loc="left", fontweight="bold")

def _new_figure(*args, **kwargs):
    figsize = kwargs.pop("figsize", None)
    facecolor = kwargs.pop("facecolor", None)
    fig = Figure(figsize=figsize, facecolor=facecolor)
    return fig, fig.subplots(*args, **kwargs)


def _png(fig):
    b = io.BytesIO()
    FigureCanvasAgg(fig)
    fig.savefig(b, format="png", dpi=150, bbox_inches="tight", facecolor="white")
    return b.getvalue()


def _set_time_axis(ax, values, tz):
    start, end = pd.Timestamp(values.min()), pd.Timestamp(values.max())
    span_hours = max((end - start).total_seconds() / 3600, 0)
    zone = ZoneInfo(tz)
    if span_hours < 1:
        target_interval = max(1, int(np.ceil(span_hours * 60 / 8)))
        interval = next(
            (step for step in (1, 2, 5, 10, 15, 30) if step >= target_interval),
            60,
        )
        ax.xaxis.set_major_locator(mdates.MinuteLocator(interval=interval, tz=zone))
        date_format = "%H:%M"
    elif span_hours <= 48:
        interval = max(1, int(np.ceil(span_hours / 8)))
        ax.xaxis.set_major_locator(mdates.HourLocator(interval=interval, tz=zone))
        date_format = "%d %b %H:%M"
    else:
        span_days = span_hours / 24
        interval = max(1, int(np.ceil(span_days / 8)))
        ax.xaxis.set_major_locator(mdates.DayLocator(interval=interval, tz=zone))
        date_format = "%d %b"
    ax.xaxis.set_major_formatter(mdates.DateFormatter(date_format, tz=zone))


def _bound_single_timestamp(ax, values):
    if pd.Series(values).nunique() == 1:
        timestamp = pd.Timestamp(pd.Series(values).iloc[0])
        ax.set_xlim(
            timestamp - pd.Timedelta(minutes=5),
            timestamp + pd.Timedelta(minutes=5),
        )


def _set_date_axis(ax, values):
    start, end = pd.Timestamp(values.min()), pd.Timestamp(values.max())
    span_days = max((end - start).days, 1)
    ax.xaxis.set_major_locator(mdates.DayLocator(interval=max(1, int(np.ceil(span_days / 8)))))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b"))


def _report_data(S, tz):
    """Prepare descriptive tables from valid normalized observations only."""
    columns = ["ts", "metric", "value", "device", "artifact", "surface"]
    if not isinstance(S, pd.DataFrame) or not {"ts", "metric", "value"}.issubset(S.columns):
        return (
            pd.DataFrame(columns=columns),
            pd.DataFrame(),
            pd.DataFrame(),
            {"timestamp_groups": 0, "daily_total_dates": 0},
        )
    d = S.copy()
    d["ts"] = pd.to_datetime(d["ts"], utc=True, errors="coerce")
    d["value"] = pd.to_numeric(d["value"], errors="coerce")
    d["metric"] = d["metric"].astype("string").str.strip()
    d = d.dropna(subset=["ts", "metric", "value"])
    d = d[np.isfinite(d["value"]) & d["metric"].ne("")].copy()
    for column in ("device", "artifact", "surface"):
        if column not in d:
            d[column] = "unknown"
    if d.empty:
        return (
            d,
            pd.DataFrame(),
            pd.DataFrame(),
            {"timestamp_groups": 0, "daily_total_dates": 0},
        )
    d["local"] = d["ts"].dt.tz_convert(tz)
    d["day"] = d["local"].dt.date
    d = d.sort_values(["ts", "metric", "artifact"], kind="stable")
    conflict_keys = ["metric", "ts", "device"]
    d["_conflict"] = d.groupby(conflict_keys, dropna=False)["value"].transform("nunique") > 1

    stats = []
    for metric, group in d.groupby("metric", sort=True):
        label, unit = METRIC_LABELS.get(str(metric), (str(metric).replace("_", " ").title(), ""))
        summary_values = group["value"]
        if metric == "steps_daily":
            valid_daily_values = []
            for _, day_group in group.groupby("day", sort=True):
                values = day_group["value"].drop_duplicates()
                if len(values) == 1:
                    valid_daily_values.append(float(values.iloc[0]))
            summary_values = pd.Series(valid_daily_values, dtype=float)
        row = {
            "Metric": label,
            "_metric": str(metric),
            "Valid records": len(group),
            "Mean": round(float(summary_values.mean()), 2),
            "Median": round(float(summary_values.median()), 2),
            "Minimum": round(float(summary_values.min()), 2),
            "Maximum": round(float(summary_values.max()), 2),
            "Unit": unit,
        }
        if metric in ("steps", "steps_daily"):
            if metric == "steps":
                totals = group.loc[~group["_conflict"], "value"]
            else:
                totals = summary_values
            row["Recorded total"] = round(float(totals.sum()), 2) if len(totals) else None
            row["Days with records"] = int(group["day"].nunique())
        stats.append(row)

    daily = []
    step_intervals = d[(d["metric"] == "steps") & ~d["_conflict"]]
    if not step_intervals.empty:
        daily_steps = step_intervals.groupby("day", sort=True)["value"].sum()
        daily.extend((day, value, "Sum of interval records") for day, value in daily_steps.items())
    step_totals = d[d["metric"] == "steps_daily"]
    conflicting_daily_dates = 0
    if not step_totals.empty:
        for day, group in step_totals.groupby("day", sort=True):
            values = group["value"].drop_duplicates()
            if len(values) == 1:
                if step_intervals.empty or day not in step_intervals["day"].values:
                    daily.append((day, float(values.iloc[0]), "Supplied daily total"))
            else:
                conflicting_daily_dates += 1
    daily_frame = pd.DataFrame(daily, columns=["Date", "Recorded steps", "Aggregation basis"])
    if not daily_frame.empty:
        daily_frame = daily_frame.drop_duplicates("Date", keep="last").sort_values("Date").reset_index(drop=True)
        daily_frame["Date"] = daily_frame["Date"].astype(str)

    conflicting_timestamp_groups = 0
    conflicting_groups = d.groupby(conflict_keys, dropna=False)["value"].nunique()
    if not conflicting_groups.empty:
        conflicting_timestamp_groups = int((conflicting_groups > 1).sum())
    return (
        d,
        pd.DataFrame(stats),
        daily_frame,
        {
            "timestamp_groups": conflicting_timestamp_groups,
            "daily_total_dates": conflicting_daily_dates,
        },
    )


def _report_hr_timeline(c):
    hr = c["d"].loc[c["d"]["metric"] == "heart_rate"]
    if hr.empty:
        return None
    fig, ax = _new_figure(figsize=(10, 4.2), facecolor="white")
    hr = hr.sort_values("ts").copy()
    interval_seconds = float(
        hr["ts"].drop_duplicates().diff().dt.total_seconds().dropna().median()
    ) if hr["ts"].drop_duplicates().size > 1 else 0.0
    gap_limit = _gap_limit(interval_seconds)

    R = c["R"]
    session_count = len(R["sessions"]) if isinstance(R["sessions"], pd.DataFrame) else 0
    state_sampling = ""
    if isinstance(R["state"], pd.DataFrame) and len(R["state"]):
        match = R["state"].loc[
            R["state"]["Parameter"].astype(str) == "Heart-rate sampling",
            "Value",
        ]
        if len(match):
            state_sampling = f"; {match.iloc[0]}"
    title = "Recorded heart rate, analysis window"
    if session_count:
        title += f" ({session_count} recording session{'s' if session_count != 1 else ''}{state_sampling})"
    _style(ax, title)
    ax.title.set_fontsize(12)

    times = hr["local"].reset_index(drop=True)
    values = hr["value"].reset_index(drop=True)
    if interval_seconds > 0:
        gaps = times.diff().dt.total_seconds().fillna(0)
        segment = (gaps > gap_limit).cumsum()
    else:
        segment = pd.Series(0, index=times.index)
    for _, indexes in segment.groupby(segment).groups.items():
        segment_times = times.loc[indexes]
        segment_values = values.loc[indexes]
        ax.plot(
            segment_times,
            segment_values,
            color=NAVY,
            linewidth=1.7,
            marker="o",
            markersize=3.2,
            markerfacecolor=NAVY,
            markeredgewidth=0,
            zorder=3,
        )

    median = float(values.median())
    q25 = float(values.quantile(0.25))
    q75 = float(values.quantile(0.75))
    ax.axhline(
        median,
        color=TEAL,
        linewidth=1.5,
        linestyle="--",
        label=f"Median {median:.0f} bpm",
    )
    ax.fill_between(
        times,
        q25,
        q75,
        color=TEAL,
        alpha=0.13,
        linewidth=0,
        label=f"Typical range (IQR {q25:.0f}–{q75:.0f} bpm)",
    )

    minimum_row = hr.loc[hr["value"].idxmin()]
    maximum_row = hr.loc[hr["value"].idxmax()]
    ax.scatter(
        [minimum_row["local"], maximum_row["local"]],
        [minimum_row["value"], maximum_row["value"]],
        s=48,
        facecolor="white",
        edgecolor=NAVY,
        linewidth=1.5,
        zorder=5,
    )
    if minimum_row["ts"] == maximum_row["ts"] and minimum_row["value"] == maximum_row["value"]:
        ax.annotate(
            f"min/max {minimum_row['value']:g} bpm\n{minimum_row['local']:%H:%M}",
            (minimum_row["local"], minimum_row["value"]),
            xytext=(0, 10),
            textcoords="offset points",
            ha="center",
            fontsize=8,
            color=NAVY,
        )
    else:
        ax.annotate(
            f"min {minimum_row['value']:g} bpm\n{minimum_row['local']:%H:%M}",
            (minimum_row["local"], minimum_row["value"]),
            xytext=(0, -25),
            textcoords="offset points",
            ha="center",
            fontsize=8,
            color=NAVY,
        )
        ax.annotate(
            f"max {maximum_row['value']:g} bpm\n{maximum_row['local']:%H:%M}",
            (maximum_row["local"], maximum_row["value"]),
            xytext=(0, 10),
            textcoords="offset points",
            ha="center",
            fontsize=8,
            color=NAVY,
        )

    data_low = float(values.min())
    data_high = float(values.max())
    y_low = min(data_low - 5.0, data_low)
    y_high = max(data_high + 5.0, data_low + 40.0)
    if y_high - y_low < 40.0:
        y_high = y_low + 40.0
    ax.set_ylim(y_low, y_high)
    ax.yaxis.set_major_locator(mdates.ticker.MultipleLocator(5))

    span_hours = max(
        (hr["ts"].max() - hr["ts"].min()).total_seconds() / 3600.0,
        0.0,
    )
    zone = ZoneInfo(c["tz"])
    if span_hours < 1.0:
        target_interval = max(1, int(np.ceil(span_hours * 60 / 8)))
        interval = next(
            (step for step in (1, 2, 5, 10, 15, 30) if step >= target_interval),
            60,
        )
        ax.xaxis.set_major_locator(mdates.MinuteLocator(interval=interval, tz=zone))
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M", tz=zone))
    else:
        ax.xaxis.set_major_locator(mdates.HourLocator(interval=max(1, int(np.ceil(span_hours / 8))), tz=zone))
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b %H:%M", tz=zone))
    local_dates = hr["local"].dt.date.nunique()
    if local_dates == 1:
        date_label = hr["local"].iloc[0].strftime("%d %b %Y")
        x_label = f"Time of day, {date_label} ({c['tz']})"
    else:
        x_label = f"Date and time ({c['tz']})"
    ax.set_xlabel(x_label, fontsize=9, color=INK)
    ax.set_ylabel("Heart rate (beats per minute, bpm)", fontsize=9, color=INK)
    ax.tick_params(labelsize=8)
    ax.legend(fontsize=8, frameon=False, loc="upper right")
    _bound_single_timestamp(ax, times)
    fig.autofmt_xdate()

    granularity = choose_granularity(span_hours)
    gap_count = int((segment.diff().fillna(0) > 0).sum()) if len(segment) else 0
    change = float(values.iloc[-1] - values.iloc[0])
    gap_text = (
        f"{gap_count} gap(s) longer than max({GAP_MIN_SECONDS / 60.0:.0f} minutes, {GAP_MEDIAN_FACTOR:g}× the median interval) remain as breaks"
        if gap_count
        else f"No gaps longer than max({GAP_MIN_SECONDS / 60.0:.0f} minutes, {GAP_MEDIAN_FACTOR:g}× the median interval) were detected"
    )
    R["report_captions"][c.get("figure_name", "report_hr_timeline")] = (
        f"X axis: local date and time ({c['tz']}). "
        "Y axis: heart rate (bpm). "
        "Connected line segments and markers represent recorded heart-rate samples; "
        f"n={len(hr)}; min {values.min():g} bpm at {minimum_row['local']:%Y-%m-%d %H:%M}, "
        f"median {median:g} bpm, mean {values.mean():.2f} bpm, "
        f"max {values.max():g} bpm at {maximum_row['local']:%Y-%m-%d %H:%M}, "
        f"first-to-last change {change:+g} bpm; median sampling interval "
        f"{_format_interval(interval_seconds)}, granularity: {granularity}. "
        f"{'A trend cannot be established from one observation. ' if len(hr) == 1 else ''}"
        f"{gap_text}; the median line and IQR band use the same recorded samples."
    )
    return fig


def _report_metric_timeline(c, metric):
    rows = c["d"].loc[c["d"]["metric"] == metric].sort_values("ts").reset_index(drop=True)
    if rows.empty:
        return None

    label, unit = METRIC_LABELS.get(
        str(metric),
        (str(metric).replace("_", " ").strip().title(), ""),
    )
    fig, ax = _new_figure(figsize=(10, 3.8), facecolor="white")
    _style(ax, f"Recorded {label.lower()} over time")
    ax.title.set_fontsize(11)

    times = rows["local"]
    values = rows["value"].astype(float)
    unique_times = rows["ts"].drop_duplicates().sort_values()
    interval_seconds = (
        float(unique_times.diff().dt.total_seconds().dropna().median())
        if len(unique_times) > 1
        else 0.0
    )
    gap_limit = _gap_limit(interval_seconds)
    gaps = times.diff().dt.total_seconds().fillna(0)
    segment = (gaps > gap_limit).cumsum()
    for _, indexes in segment.groupby(segment).groups.items():
        ax.plot(
            times.loc[indexes],
            values.loc[indexes],
            color=NAVY,
            linewidth=1.5,
            marker="o",
            markersize=3.0,
            markerfacecolor=NAVY,
            markeredgewidth=0,
            zorder=3,
        )

    median = float(values.median())
    q25 = float(values.quantile(0.25))
    q75 = float(values.quantile(0.75))
    ax.axhline(
        median,
        color=TEAL,
        linewidth=1.4,
        linestyle="--",
        label=f"Median {median:g}{f' {unit}' if unit else ''}",
    )
    ax.fill_between(
        times,
        q25,
        q75,
        color=TEAL,
        alpha=0.13,
        linewidth=0,
        label=f"Typical range (IQR {q25:g}–{q75:g}{f' {unit}' if unit else ''})",
    )

    min_index = values.idxmin()
    max_index = values.idxmax()
    minimum_row = rows.loc[min_index]
    maximum_row = rows.loc[max_index]
    ax.scatter(
        [minimum_row["local"], maximum_row["local"]],
        [minimum_row["value"], maximum_row["value"]],
        s=46,
        facecolor="white",
        edgecolor=NAVY,
        linewidth=1.4,
        zorder=5,
    )
    unit_suffix = f" {unit}" if unit else ""
    if min_index == max_index:
        ax.annotate(
            f"min / max {minimum_row['value']:g}{unit_suffix}",
            (minimum_row["local"], minimum_row["value"]),
            xytext=(0, 9),
            textcoords="offset points",
            ha="center",
            fontsize=7,
            color=NAVY,
        )
    else:
        ax.annotate(
            f"min {minimum_row['value']:g}{unit_suffix}",
            (minimum_row["local"], minimum_row["value"]),
            xytext=(0, -18),
            textcoords="offset points",
            ha="center",
            fontsize=7,
            color=NAVY,
        )
        ax.annotate(
            f"max {maximum_row['value']:g}{unit_suffix}",
            (maximum_row["local"], maximum_row["value"]),
            xytext=(0, 8),
            textcoords="offset points",
            ha="center",
            fontsize=7,
            color=NAVY,
        )

    low, high = float(values.min()), float(values.max())
    padding = max((high - low) * 0.08, abs(low) * 0.02, 0.5)
    ax.set_ylim(low - padding, high + padding)
    local_dates = times.dt.date.nunique()
    if local_dates == 1:
        x_label = f"Time of day, {times.iloc[0]:%d %b %Y} ({c['tz']})"
    else:
        x_label = f"Date and time ({c['tz']})"
    ax.set_xlabel(x_label, fontsize=8, color=INK)
    ax.set_ylabel(f"{label} ({unit})" if unit else label, fontsize=8, color=INK)
    ax.tick_params(labelsize=7)
    ax.legend(fontsize=7, frameon=False, loc="upper right")
    _bound_single_timestamp(ax, times)
    _set_time_axis(ax, times, c["tz"])
    fig.autofmt_xdate()

    change = float(values.iloc[-1] - values.iloc[0])
    span_hours = max((rows["ts"].max() - rows["ts"].min()).total_seconds() / 3600, 0.0)
    conflict_count = int(rows["_conflict"].sum())
    gap_count = int((segment.diff().fillna(0) > 0).sum())
    caption = (
        f"X axis: local date and time ({c['tz']}). "
        f"Y axis: {label}{f' ({unit})' if unit else ''}. "
        f"n={len(rows)}; min {low:g}{unit_suffix} at {minimum_row['local']:%Y-%m-%d %H:%M}, "
        f"median {median:g}{unit_suffix}, mean {values.mean():.3g}{unit_suffix}, "
        f"max {high:g}{unit_suffix} at {maximum_row['local']:%Y-%m-%d %H:%M}, "
        f"first-to-last change {change:+g}{unit_suffix}; "
        f"granularity: {choose_granularity(span_hours)}. "
    )
    if len(rows) == 1:
        caption += "A trend cannot be established from one observation. "
    if conflict_count:
        caption += (
            f"{conflict_count} conflicting observation(s) are shown individually; "
            "no aggregate is inferred. "
        )
    if gap_count:
        caption += (
            f"{gap_count} gap(s) longer than max({GAP_MIN_SECONDS / 60.0:.0f} minutes, "
            f"{GAP_MEDIAN_FACTOR:g}× the median sampling interval) remain unconnected."
        )
    else:
        caption += (
            f"No gaps longer than max({GAP_MIN_SECONDS / 60.0:.0f} minutes, "
            f"{GAP_MEDIAN_FACTOR:g}× the median sampling interval) were detected."
        )
    c["R"]["report_captions"][c["figure_name"]] = caption
    return fig


def _report_daily_hr(c):
    hr = c["d"].loc[(c["d"]["metric"] == "heart_rate") & ~c["d"]["_conflict"]]
    daily = hr.groupby("day", sort=True)["value"].mean()
    if daily.index.nunique() < 2:
        return None
    fig, ax = _new_figure(figsize=(9, 2.5), facecolor="white")
    _style(ax, "Daily mean recorded heart rate")
    x = pd.to_datetime(daily.index.astype(str))
    ax.scatter(x, daily.values, s=22, color=NAVY, label="Daily mean")
    ax.set_xlabel("Date", fontsize=7)
    ax.set_ylabel("Mean heart rate (bpm)", fontsize=7)
    _set_date_axis(ax, x)
    ax.legend(fontsize=7, frameon=False)
    span_hours = (hr["ts"].max() - hr["ts"].min()).total_seconds() / 3600.0
    granularity = choose_granularity(span_hours)
    c["R"]["report_captions"][c["figure_name"]] = (
        f"X axis: local date ({c['tz']}). Y axis: mean heart rate (bpm). "
        f"One point represents the mean of n={len(hr)} recorded heart-rate samples on that date; "
        f"granularity: {granularity}. Dates with no recorded samples leave gaps."
    )
    return fig


def _report_hourly_hr(c):
    hr = c["d"].loc[(c["d"]["metric"] == "heart_rate") & ~c["d"]["_conflict"]]
    hourly = hr.groupby(hr["local"].dt.hour)["value"].mean()
    if hourly.index.nunique() < 2:
        return None
    fig, ax = _new_figure(figsize=(8, 2.5), facecolor="white")
    _style(ax, "Mean recorded heart rate by hour of day")
    ax.bar(hourly.index, hourly.values, color=STEEL, width=.8, label="Mean heart rate")
    ax.set_xticks(range(0, 24, 2))
    ax.set_xlabel(f"Hour of day ({c['tz']})", fontsize=7)
    ax.set_ylabel("Mean heart rate (bpm)", fontsize=7)
    ax.legend(fontsize=7, frameon=False)
    span_hours = (hr["ts"].max() - hr["ts"].min()).total_seconds() / 3600.0
    granularity = choose_granularity(span_hours)
    c["R"]["report_captions"][c["figure_name"]] = (
        f"X axis: hour of day ({c['tz']}). Y axis: mean heart rate (bpm). "
        f"One bar represents the mean of n={len(hr)} recorded heart-rate samples in that hour; "
        f"granularity: {granularity}. Hours with no recorded samples are left as gaps."
    )
    return fig


def _report_daily_steps(c):
    d = c["daily"]
    if len(d) < 1:
        return None
    fig, ax = _new_figure(figsize=(9, 2.7), facecolor="white")
    _style(ax, "Recorded step values aggregated by date (daily coverage not established)")
    x = pd.to_datetime(d["Date"])
    ax.bar(x, d["Recorded steps"], color=TEAL, width=.8, label="Recorded step sum/value")
    ax.set_xlabel("Date", fontsize=7)
    ax.set_ylabel("Recorded step values (steps)", fontsize=7)
    _set_date_axis(ax, x)
    ax.legend(fontsize=7, frameon=False)
    span_hours = max(
        (
            pd.to_datetime(d["Date"]).max()
            - pd.to_datetime(d["Date"]).min()
        ).total_seconds()
        / 3600.0,
        0.0,
    )
    granularity = choose_granularity(span_hours)
    c["R"]["report_captions"][c["figure_name"]] = (
        f"X axis: local date ({c['tz']}). Y axis: recorded step values (steps). "
        f"One bar represents one date's recorded sum/value for n={len(d)} date row(s); "
        f"granularity: {granularity}. Full-day coverage is not established."
    )
    return fig


def _report_step_timeline(c):
    steps = c["d"].loc[(c["d"]["metric"] == "steps") & ~c["d"]["_conflict"]]
    if len(steps) < 2 or steps["ts"].nunique() < 2:
        return None
    hourly = steps.set_index("local")["value"].resample("1h").sum(min_count=1).dropna()
    if len(hourly) < 2:
        return None
    fig, ax = _new_figure(figsize=(9, 2.7), facecolor="white")
    _style(ax, "Recorded steps by hour")
    ax.bar(hourly.index, hourly.values, width=.035, color=TEAL, label="Recorded hourly total")
    ax.set_xlabel(f"Date and time ({c['tz']})", fontsize=7)
    ax.set_ylabel("Steps per recorded hour (steps)", fontsize=7)
    _set_time_axis(ax, hourly.index, c["tz"])
    ax.legend(fontsize=7, frameon=False)
    fig.autofmt_xdate()
    span_hours = (hourly.index.max() - hourly.index.min()).total_seconds() / 3600.0
    granularity = choose_granularity(span_hours)
    c["R"]["report_captions"][c["figure_name"]] = (
        f"X axis: local date and time ({c['tz']}). "
        "Y axis: recorded step values (steps). "
        f"One bar represents n={len(hourly)} hourly recorded step total(s); "
        f"granularity: {granularity}. Unobserved hours are left as gaps and are not treated as zero."
    )
    return fig


def _report_spo2_timeline(c):
    spo2 = c["d"].loc[c["d"]["metric"] == "spo2"].sort_values("ts")
    if len(spo2) < 7:
        return None
    fig, ax = _new_figure(figsize=(9, 2.5), facecolor="white")
    _style(ax, "Recorded SpO2 over time")
    interval_seconds = float(
        spo2["ts"].drop_duplicates().diff().dt.total_seconds().dropna().median()
    ) if spo2["ts"].drop_duplicates().size > 1 else 0.0
    gap_limit = 2.5 * interval_seconds if interval_seconds > 0 else 0.0
    gaps = spo2["local"].diff().dt.total_seconds().fillna(0)
    segment = (gaps > gap_limit).cumsum() if gap_limit > 0 else pd.Series(0, index=spo2.index)
    for _, segment_rows in spo2.groupby(segment):
        ax.plot(segment_rows["local"], segment_rows["value"], color=NAVY, linewidth=1.0)
    ax.scatter(spo2["local"], spo2["value"], s=18, color=TEAL)
    ax.set_xlabel(f"Date and time ({c['tz']})", fontsize=7)
    ax.set_ylabel("SpO2 (%)", fontsize=7)
    _set_time_axis(ax, spo2["local"], c["tz"])
    ax.legend(
        handles=[Line2D([0], [0], color=NAVY, lw=1.0, marker="o", markersize=4, label="Recorded SpO2")],
        fontsize=7,
        frameon=False,
    )
    span_hours = (spo2["ts"].max() - spo2["ts"].min()).total_seconds() / 3600.0
    c["R"]["report_captions"][c["figure_name"]] = (
        f"X axis: local date and time ({c['tz']}). Y axis: SpO2 (%). "
        f"One point represents one of n={len(spo2)} recorded SpO2 readings; "
        f"granularity: {choose_granularity(span_hours)}. "
        "Gaps are left unconnected."
    )
    return fig


def _report_sleep_timeline(c):
    sleep = c["d"].loc[c["d"]["metric"] == "sleep_duration"].sort_values("ts")
    if len(sleep) < 7:
        return None
    fig, ax = _new_figure(figsize=(9, 2.5), facecolor="white")
    _style(ax, "Recorded sleep-session durations")
    interval_seconds = float(
        sleep["ts"].drop_duplicates().diff().dt.total_seconds().dropna().median()
    ) if sleep["ts"].drop_duplicates().size > 1 else 0.0
    gap_limit = 2.5 * interval_seconds if interval_seconds > 0 else 0.0
    gaps = sleep["local"].diff().dt.total_seconds().fillna(0)
    segment = (gaps > gap_limit).cumsum() if gap_limit > 0 else pd.Series(0, index=sleep.index)
    for _, segment_rows in sleep.groupby(segment):
        ax.plot(segment_rows["local"], segment_rows["value"], color=NAVY, linewidth=.8)
    ax.scatter(sleep["local"], sleep["value"], s=22, color=TEAL)
    ax.set_xlabel(f"Start time ({c['tz']})", fontsize=7)
    ax.set_ylabel("Recorded duration (hours)", fontsize=7)
    _set_time_axis(ax, sleep["local"], c["tz"])
    ax.legend(
        handles=[Line2D([0], [0], color=NAVY, lw=.8, marker="o", markersize=4, label="Recorded session duration")],
        fontsize=7,
        frameon=False,
    )
    span_hours = (sleep["ts"].max() - sleep["ts"].min()).total_seconds() / 3600.0
    c["R"]["report_captions"][c["figure_name"]] = (
        f"X axis: local start time ({c['tz']}). Y axis: recorded duration (hours). "
        f"One point represents one of n={len(sleep)} recorded sleep sessions; "
        f"granularity: {choose_granularity(span_hours)}. "
        "No sleep stages or behavioural interpretation are inferred."
    )
    return fig


REPORT_FIGS = {
    "report_hr_timeline": _report_hr_timeline,
    "report_daily_hr": _report_daily_hr,
    "report_hourly_hr": _report_hourly_hr,
    "report_daily_steps": _report_daily_steps,
    "report_step_timeline": _report_step_timeline,
    "report_spo2_timeline": _report_spo2_timeline,
    "report_sleep_timeline": _report_sleep_timeline,
}

# ---------------- figures (all white background) ----------------
def f_daily(c):
    D = c["D"].dropna(subset=["Steps"]) if "Steps" in c["D"] else c["D"]
    if "Steps" not in D: return None
    fig, ax = _new_figure(figsize=(9, 2.6), facecolor="white"); _style(ax, "Recorded step values grouped by date"); x = pd.to_datetime(D.index)
    colors = np.where(D.valid, NAVY, "#C5CEDB") if "valid" in D else TEAL
    ax.bar(x, D.Steps, color=colors, width=.8, label="Daily total")
    if "valid" in D and D.valid.any():
        m = D[D.valid].Steps.mean(); ax.axhline(m, color=AMBER, lw=1, ls="--", label="Mean on threshold-met days")
    if "valid" in D:
        ax.legend(handles=[
            Patch(fc=NAVY, label=c["coverage_label"]),
            Patch(fc="#C5CEDB", label="Coverage threshold not met"),
        ] + ([Line2D([0], [0], color=AMBER, ls="--", label="Mean on threshold-met days")] if D.valid.any() else []),
            fontsize=7, frameon=False)
    else:
        ax.legend(fontsize=7, frameon=False)
    ax.set_xlabel("Date", fontsize=7); ax.set_ylabel("Sum of recorded step values (steps)", fontsize=7)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b")); ax.xaxis.set_major_locator(mdates.AutoDateLocator(maxticks=12)); return fig

def f_heat(c):
    st = c["st"]
    if not len(st): return None
    pv = st.pivot_table(index="day", columns="hour", values="value", aggfunc="sum").reindex(columns=range(24))
    fig, ax = _new_figure(figsize=(9, 3.2), facecolor="white"); _style(ax, "Recorded steps by day and hour"); ax.grid(False)
    im = ax.imshow(np.ma.masked_invalid(pv.values), aspect="auto", cmap="Blues", interpolation="nearest"); k = max(1, len(pv) // 8); ax.set_yticks(range(0, len(pv), k)); ax.set_yticklabels([str(x) for x in pv.index[::k]], fontsize=6); ax.set_xticks(range(0, 24, 3)); ax.set_xlabel("Hour of day", fontsize=7); ax.set_ylabel("Date", fontsize=7)
    cb = fig.colorbar(im, ax=ax, shrink=.8); cb.set_label("Recorded steps (steps)", fontsize=7); cb.ax.tick_params(labelsize=6); return fig

def f_hourly(c):
    h = c["prof"]["hourly"]
    if not len(h): return None
    metrics = [metric for metric in ("heart_rate", "steps") if metric in h]
    fig, axes = _new_figure(1, len(metrics), figsize=(4.5 * len(metrics), 2.6), squeeze=False, facecolor="white")
    for ax, metric in zip(axes[0], metrics):
        if metric == "heart_rate":
            _style(ax, "Mean heart rate by hour of day")
            ax.plot(h.hour, h.heart_rate, color=NAVY, lw=1.6, marker="o", label="Mean heart rate")
            ax.set_ylabel("Mean heart rate (bpm)", fontsize=7)
        else:
            _style(ax, "Recorded step values by hour of day")
            ax.bar(h.hour, h.steps, color=TEAL, width=.8, label="Mean steps per sample")
            ax.set_ylabel("Mean steps per sample (steps)", fontsize=7)
        ax.set_xlabel("Hour of day", fontsize=7)
        ax.legend(fontsize=7, frameon=False)
    return fig

def f_period(c):
    s = c["R"].get("_share")
    if s is None: return None
    fig, ax = _new_figure(figsize=(9, 1.9), facecolor="white"); _style(ax, "Recorded step share by period of day (coverage-threshold days)"); ax.grid(axis="x", color=GRID); ax.grid(axis="y", visible=False)
    ax.barh(s.index[::-1], (s.values * 100)[::-1], color=[TEAL if v == s.max() else STEEL for v in s.values[::-1]])
    for i, v in enumerate(s.values[::-1]): ax.text(v * 100 + .5, i, f"{v:.0%}", va="center", fontsize=7, color=INK)
    ax.set_xlim(0, max(s.values) * 100 * 1.15)
    ax.set_xlabel("Share of recorded steps (%)", fontsize=7); ax.set_ylabel("Time period", fontsize=7)
    ax.legend(handles=[Patch(fc=TEAL, label="Largest recorded share"), Patch(fc=STEEL, label="Other recorded share")], fontsize=7, frameon=False)
    return fig

def f_window(c):
    D = c["D"]
    if "first_h" not in D or D.first_h.notna().sum() < 2: return None
    E = D.dropna(subset=["first_h"]); y = np.arange(len(E)); fig, ax = _new_figure(figsize=(9, 3.0), facecolor="white"); _style(ax, "Daily recorded step window (>=100 recorded steps/hour)"); ax.grid(axis="x", color=GRID); ax.grid(axis="y", visible=False)
    ax.hlines(y, E.first_h, E.last_h, colors=np.where(E.valid, NAVY, "#C5CEDB"), lw=3.5); ax.set_xlim(0, 24); ax.set_xticks(range(0, 25, 3)); ax.set_xlabel("Hour of day", fontsize=7); ax.set_ylabel("Date", fontsize=7)
    k = max(1, len(E) // 10); ax.set_yticks(y[::k]); ax.set_yticklabels([str(x) for x in E.index[::k]], fontsize=6); ax.invert_yaxis()
    ax.legend(handles=[Patch(fc=NAVY, label=c["coverage_label"]), Patch(fc="#C5CEDB", label="Coverage threshold not met")], fontsize=7, frameon=False)
    return fig

def f_hr(c):
    hr = c["hr"]
    if not len(hr): return None
    x = hr.set_index("ln").value.resample("1h").mean(); fig, ax = _new_figure(figsize=(9, 2.5), facecolor="white"); _style(ax, "Heart rate over the capture window (hourly mean; breaks = no data)")
    ax.plot(x.index, x.values, color=NAVY, lw=.9, label="Hourly mean of recorded samples")
    a = c["anom"]
    if len(a): ax.scatter(a.t, a.bpm, s=22, color=AMBER, zorder=3, label="Statistical outlier (robust z-score)")
    ax.set_xlabel("Date and time", fontsize=7); ax.set_ylabel("Heart rate (bpm)", fontsize=7)
    ax.legend(fontsize=7, frameon=False)
    ax.xaxis.set_major_locator(mdates.AutoDateLocator(maxticks=10)); ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b")); return fig

def f_state(c):
    D, st, hr = c["D"], c["st"], c["hr"]; days = list(D.index); idx = {x: i for i, x in enumerate(days)}; M = np.zeros((len(days), 24))
    for df, v in ((st, 1), (hr, 2)):
        if len(df):
            for dy, h in df[["day", "hour"]].drop_duplicates().itertuples(index=False): M[idx[dy], h] = v
    if not M.any(): return None
    fig, ax = _new_figure(figsize=(9, 3.2), facecolor="white"); _style(ax, "Observed metric availability by day and hour"); ax.grid(False)
    ax.imshow(M, aspect="auto", cmap=ListedColormap(["#FFFFFF", "#AFC3DD", NAVY]), vmin=0, vmax=2, interpolation="nearest")
    ax.set_xticks(np.arange(-.5, 24, 1), minor=True); ax.set_yticks(np.arange(-.5, len(days), 1), minor=True); ax.grid(which="minor", color=GRID, lw=.4); ax.tick_params(which="minor", length=0)
    k = max(1, len(days) // 8); ax.set_yticks(range(0, len(days), k)); ax.set_yticklabels([str(x) for x in days[::k]], fontsize=6); ax.set_xticks(range(0, 24, 3)); ax.set_xlabel("Hour of day", fontsize=7); ax.set_ylabel("Date", fontsize=7)
    ax.legend(handles=[Patch(fc=NAVY, label="Heart-rate records"), Patch(fc="#AFC3DD", label="Step records only"), Patch(fc="white", ec="#9AA5B5", label="No records observed")], fontsize=7, frameon=False, loc="upper center", bbox_to_anchor=(.5, -.18), ncol=3); return fig

FIGS = {"daily_steps": f_daily, "heatmap": f_heat, "hourly": f_hourly, "period": f_period, "window": f_window, "hr_timeline": f_hr, "state_map": f_state}

# ---------------- tables ----------------
def build_insights(S, F, prof, tz):
    report_samples, report_stats, report_daily, report_conflicts = _report_data(S, tz)
    report_context = {
        "d": report_samples,
        "daily": report_daily,
        "tz": tz,
    }
    R = {
        "kpis": [],
        "daily": pd.DataFrame(),
        "behaviour": pd.DataFrame(),
        "events": pd.DataFrame(),
        "identity": pd.DataFrame(),
        "state": pd.DataFrame(),
        "state_cards": [],
        "sessions": pd.DataFrame(),
        "notes": [],
        "png": {},
        "figures": {},
        "report_captions": {},
        "tz": tz,
        "report_samples": report_samples,
        "report_stats": report_stats,
        "report_daily": report_daily,
        "report_conflicts": report_conflicts,
        "report_figures": [],
    }
    report_context["R"] = R
    report_context["figure_name"] = ""
    def figure(n):
        if n not in R["figures"]:
            if n.startswith("report_metric_"):
                report_context["figure_name"] = n
                metric = n[len("report_metric_"):]
                f = (
                    _report_metric_timeline(report_context, metric)
                    if len(report_samples)
                    else None
                )
            elif n in REPORT_FIGS:
                report_context["figure_name"] = n
                f = REPORT_FIGS[n](report_context) if len(report_samples) else None
            else:
                f = FIGS[n](ctx) if "D" in ctx else None
                if n == "state_map" and f is not None:
                    D = ctx["D"]
                    R["report_captions"][n] = (
                        f"X axis: hour of day ({tz}). Y axis: date (local calendar date). "
                        f"One cell represents observed metric availability for n={len(D)} date row(s); "
                        "granularity: hourly. White cells indicate no observed heart-rate or step record "
                        "and are left as gaps."
                    )
            R["figures"][n] = f
        return R["figures"][n]

    def fig(n):
        if n not in R["png"]:
            f = figure(n)
            R["png"][n] = None if f is None else _png(f)
        return R["png"][n]

    R["fig"] = fig
    R["figure"] = figure
    ctx = {"R": R, "prof": prof}
    if not isinstance(S, pd.DataFrame) or S.empty: return R
    d = S.copy(); d["ln"] = d.ts.dt.tz_convert(tz).dt.tz_localize(None); d["day"] = d.ln.dt.date; d["hour"] = d.ln.dt.hour; d["lh"] = d.ln.dt.floor("h")
    hr, st = d[d.metric == "heart_rate"], d[d.metric == "steps"]
    daily_st = d[d.metric == "steps_daily"]
    M = prof["metrics"]; step_s = lambda x: float(x.ln.sort_values().diff().dt.total_seconds().median()) if len(x) > 1 else np.nan
    D = pd.DataFrame(index=pd.Index(sorted(d.day.unique()), name="Date"))
    if len(st) or len(daily_st):
        interval_daily = st.groupby("day").value.sum()
        aggregate_daily = daily_st.groupby("day").value.sum()
        D["Steps"] = interval_daily.combine_first(aggregate_daily)
    if len(st):
        mv = st[st.value > 0]
        act = st.groupby(["day", "lh"]).value.sum().reset_index(); act = act[act.value >= 100]                      # an "active hour" = >=100 steps (ignores stray night steps)
        D["first_h"] = act.groupby("day").lh.min().map(lambda t: t.hour); D["last_h"] = act.groupby("day").lh.max().map(lambda t: t.hour + 1); i = step_s(st)
        if i <= 300: D["Active min"] = (mv.groupby("day").size() * i / 60).round()
    if len(hr):
        D["Worn h"] = hr.groupby("day").lh.nunique(); D["Mean HR"] = hr.groupby("day").value.mean().round(); D["valid"] = D["Worn h"].fillna(0) >= 10
        coverage_label = "At least 10 distinct heart-rate hours"
    elif len(st):
        D["valid"] = st.groupby("day").lh.nunique().reindex(D.index).fillna(0) >= 12
        coverage_label = "At least 12 distinct step-record hours"
        R["notes"].append("No heart-rate stream: device wear cannot be confirmed; daily coverage uses step-record hours only.")
    elif len(daily_st):
        D["valid"] = False; coverage_label = "No sub-day coverage threshold available"
        R["notes"].append("Daily step totals have no recording-coverage detail; device wear cannot be confirmed from these totals.")
    else:
        D["valid"] = False; coverage_label = "No coverage threshold available"
    D["valid"] = D["valid"].fillna(False).astype(bool); V = D[D.valid]; nv = len(V)
    T = pd.DataFrame({"Date": [str(x) for x in D.index]})
    if "Steps" in D:
        T["Steps"] = D.Steps.fillna(0).astype(int).values
        if "Active min" in D: T["Active min"] = D["Active min"].astype("Int64").values
        if "first_h" in D:
            T["Active from"] = D.first_h.map(lambda x: "–" if pd.isna(x) else hh(x)).values
            T["Active to"] = D.last_h.map(lambda x: "–" if pd.isna(x) else hh(x)).values
        else:
            T["Active from"] = "–"
            T["Active to"] = "–"
    if "Worn h" in D: T["Worn h"] = D["Worn h"].fillna(0).astype(int).values; T["Mean HR"] = D["Mean HR"].astype("Int64").values
    T["Valid day"] = np.where(D.valid, "Yes", "No"); R["daily"] = T
    # ---- behaviour
    B = []; add = lambda a, b, c, k: B.append({"Behaviour": a, "Finding": b, "Basis": c, "Confidence": round(float(k), 2)})
    if nv >= 3 and "first_h" in V and V.first_h.notna().sum() >= 3: add("Typical active window", f"{hh(V.first_h.median())} – {hh(V.last_h.median())}", f"median first/last hour with >=100 steps over {nv} worn days", min(.8, .3 + nv / 20))
    if "peak_hour" in M: add("Peak movement hour", f"{M['peak_hour']:02d}:00 – {M['peak_hour'] + 1:02d}:00", "hour-of-day step totals", .6)
    if nv >= 2 and len(st):
        sv = st[st.day.isin(V.index)]; sh = sv.groupby(pd.cut(sv.hour, [-1, 5, 11, 17, 23], labels=PERIODS), observed=False).value.sum(); sh = sh / sh.sum() if sh.sum() else None
        if sh is not None: R["_share"] = sh; add("Dominant movement period", f"{sh.idxmax()} ({sh.max():.0%} of steps)", f"step totals on {nv} worn days", .6)
    if "Steps" in V:
        wk = np.array([x.weekday() < 5 for x in V.index], dtype=bool); wd, we = V.Steps[wk], V.Steps[~wk]
        if len(wd) >= 2 and len(we) >= 2: p = (we.mean() / max(wd.mean(), 1) - 1) * 100; add("Weekday vs weekend", f"Weekend {abs(p):.0f}% {'higher' if p > 0 else 'lower'} ({we.mean():,.0f} vs {wd.mean():,.0f} steps/day)", f"{len(wd)} weekdays vs {len(we)} weekend days, worn", .4)
        else: R["notes"].append("Weekday/weekend pattern NOT assessed: needs >=2 worn weekdays and >=2 worn weekend days.")
    if len(hr) and len(st):
        j = pd.concat([hr.set_index("ln").value.resample("5min").mean(), st.set_index("ln").value.resample("5min").sum(min_count=1)], axis=1, keys=["hr", "st"], sort=True).dropna(); a_, b_ = j[j.st > 0].hr, j[j.st == 0].hr
        if len(a_) >= 24 and len(b_) >= 24: add("Cardiac response to movement", f"{b_.median():.0f} bpm still → {a_.median():.0f} bpm moving", f"{len(a_)} moving vs {len(b_)} still 5-min windows", .6)
    if "rest_onset" in M: add("Main rest block", f"starts ≈ {M['rest_onset']}, lasts ≈ {M['rest_hours']} h", "zero-step, low-HR runs; inferred, not sleep staging", .5)
    R["behaviour"] = pd.DataFrame(B, columns=["Behaviour", "Finding", "Basis", "Confidence"])
    # ---- device states
    ident = F[F.category == "device"][["key", "value", "artifact"]].drop_duplicates().rename(columns={"key": "Field", "value": "Value", "artifact": "Source artefact"}) if len(F) else pd.DataFrame()
    tags = sorted({f"{v}" for v in d.vendor.unique() if v not in ("unknown", "csv", "ble-gatt")})
    if tags: ident = pd.concat([ident, pd.DataFrame([{"Field": "Vendor tag in data", "Value": ", ".join(tags), "Source artefact": "-"}])])
    R["identity"] = ident if len(ident) else pd.DataFrame([{"Field": "Device identity", "Value": "Not recorded in the supplied artefacts", "Source artefact": "-"}])
    span = max((d.ln.max() - d.ln.min()).total_seconds() / 3600, 1e-9); rows = [{"Parameter": "Capture window", "Value": f"{d.ln.min():%Y-%m-%d %H:%M} → {d.ln.max():%Y-%m-%d %H:%M} ({tz})", "Basis": "first/last sample"}]; gap_txt = "–"
    if len(hr):
        t = hr.ln.sort_values().reset_index(drop=True); g = (t.diff().dt.total_seconds().fillna(1e9) > 1800).cumsum(); ss_ = t.groupby(g).agg(start="min", end="max"); ss_["hours"] = (ss_.end - ss_.start).dt.total_seconds() / 3600
        gaps = (ss_.start.shift(-1) - ss_.end).dropna(); worn = int(D["Worn h"].sum()); cov = min(100, 100 * worn / span)
        rows += [{"Parameter": "Wear state", "Value": f"worn/recording ≈ {worn} h of {span:.0f} h ({cov:.0f}%)", "Basis": "hours containing heart-rate data"}, {"Parameter": "Recording sessions", "Value": f"{len(ss_)} (gap > 30 min starts a new session)", "Basis": "heart-rate timestamps"}]
        if len(gaps): gi = gaps.idxmax(); gap_txt = f"{gaps.max().total_seconds() / 3600:.1f} h"; rows.append({"Parameter": "Longest non-recording gap", "Value": f"{ss_.end[gi]:%Y-%m-%d %H:%M} → {ss_.start[gi + 1]:%Y-%m-%d %H:%M} ({gap_txt})", "Basis": "off-wrist, dead battery or not synced; cause not determinable"})
        rows.append({"Parameter": "Heart-rate sampling", "Value": f"≈ every {step_s(hr):.0f} s", "Basis": "median interval"})
        R["sessions"] = ss_.sort_values("hours", ascending=False).head(15).assign(Start=lambda x: x.start.dt.strftime("%Y-%m-%d %H:%M"), End=lambda x: x.end.dt.strftime("%Y-%m-%d %H:%M"), Hours=lambda x: x.hours.round(1))[["Start", "End", "Hours"]]
        R["state_cards"] = [("Wear coverage", f"{cov:.0f}%"), ("Recording sessions", str(len(ss_))), ("Longest gap", gap_txt), ("HR sampling", f"{step_s(hr):.0f} s")]
    else: rows.append({"Parameter": "Wear state", "Value": "cannot be determined", "Basis": "no heart-rate stream; zero steps cannot be told apart from the watch being off"})
    if len(st): rows.append({"Parameter": "Step sampling", "Value": f"≈ every {step_s(st):.0f} s", "Basis": "median interval"})
    bt = d[d.metric == "battery"]
    if len(bt): rows.append({"Parameter": "Battery", "Value": f"latest {bt.sort_values('ln').value.iloc[-1]:.0f}% · minimum {bt.value.min():.0f}% at {bt.loc[bt.value.idxmin(), 'ln']:%Y-%m-%d %H:%M}", "Basis": "BLE battery characteristic"}); R["state_cards"].append(("Battery (latest)", f"{bt.sort_values('ln').value.iloc[-1]:.0f}%"))
    rows.append({"Parameter": "Source artefacts", "Value": ", ".join(sorted(d.artifact.unique()))[:160], "Basis": "provenance"}); R["state"] = pd.DataFrame(rows)
    # ---- timeline of key events
    ev = [(d.ln.min(), "Capture start", "first sample in the evidence"), (d.ln.max(), "Capture end", "last sample in the evidence")]; an = pd.DataFrame(columns=["t", "bpm"])
    if len(hr):
        r = hr.loc[hr.value.idxmax()]; mv_ = len(st) and st[(st.ln >= r.ln - pd.Timedelta("5min")) & (st.ln <= r.ln + pd.Timedelta("5min"))].value.sum() > 0
        ev.append((r.ln, "Highest heart rate", f"{r.value:.0f} bpm, {'during recorded movement' if mv_ else 'no movement recorded nearby'}"))
        a = prof["anomalies"]
        if len(a):
            a = a.assign(t=pd.to_datetime(a.time).dt.tz_convert(tz).dt.tz_localize(None)); an = a.rename(columns={"bpm": "bpm"})[["t", "bpm"]]
            for _, x in a.reindex(a.robust_z.abs().sort_values(ascending=False).index).head(4).iterrows(): ev.append((x.t, "Heart-rate excursion at rest", f"{x.bpm:.0f} bpm (robust z {x.robust_z})"))
        ev.append((ss_.start[ss_.hours.idxmax()], "Longest recording session begins", f"{ss_.hours.max():.1f} h until {ss_.end[ss_.hours.idxmax()]:%Y-%m-%d %H:%M}"))
        if len(gaps): ev.append((ss_.end[gi], "Longest non-recording gap begins", f"lasts {gap_txt}"))
    if nv and "Steps" in V: dm = V.Steps.idxmax(); hs = st[st.day == dm].groupby("lh").value.sum(); ev.append((hs.idxmax(), "Most active worn day: peak hour", f"{dm}: {int(V.Steps.max()):,} steps that day; peak hour {int(hs.max())} steps"))
    if len(bt): ev.append((bt.loc[bt.value.idxmin(), "ln"], "Lowest battery reading", f"{bt.value.min():.0f}%"))
    R["events"] = pd.DataFrame(sorted(ev, key=lambda e: e[0]), columns=["Timestamp", "Event", "Detail"]).assign(Timestamp=lambda x: x.Timestamp.dt.strftime("%Y-%m-%d %H:%M"))
    # ---- KPIs
    avg_step_key = "avg_daily_steps" if "avg_daily_steps" in M else "avg_recorded_daily_steps"
    avg_step_label = "Avg worn-day steps" if avg_step_key == "avg_daily_steps" else "Avg recorded daily steps"
    sm = {"Resting HR": f"{M['resting_hr']} bpm" if "resting_hr" in M else "n/a", "Mean HR": f"{M['avg_hr']} bpm" if "avg_hr" in M else "n/a", avg_step_label: f"{M[avg_step_key]:,}" if avg_step_key in M else "n/a", "Peak movement hour": f"{M['peak_hour']:02d}:00" if "peak_hour" in M else "n/a",
          "Mean SpO2": f"{M['avg_spo2']:.1f}%" if "avg_spo2" in M else "n/a", "Mean sleep-session duration": f"{M['avg_recorded_sleep_session_hours']:.2f} h" if "avg_recorded_sleep_session_hours" in M else "n/a",
          "Days covered": str(len(D)), "Valid worn days": str(nv), "Wear coverage": R["state_cards"][0][1] if R["state_cards"] else "n/a", "Samples": f"{len(S):,}"}
    R["kpis"] = list(sm.items())
    ctx.update(d=d, D=D, hr=hr, st=st, anom=an, coverage_label=coverage_label)

    available_metrics = sorted(report_samples["metric"].astype(str).unique())
    R["report_figures"] = [
        "report_hr_timeline"
        if metric == "heart_rate"
        else f"report_metric_{metric}"
        for metric in available_metrics
    ]
    R["report_figures"] = [
        name for name in dict.fromkeys(R["report_figures"]) if R["fig"](name)
    ]
    return R
