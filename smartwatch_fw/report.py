"""Conditional HTML report generation from normalized evidence and analysis."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

import pandas as pd

from . import VERSION
from .insights import (
    METRIC_LABELS,
    build_insights,
)
from .profile import (
    GAP_MEDIAN_FACTOR,
    GAP_MIN_SECONDS,
    ROBUST_OUTLIER_SCALE,
    ROBUST_OUTLIER_THRESHOLD,
)


STATUS_STYLES = {
    "HUMAN_METRICS_AVAILABLE": ("success", "#2F6B3A"),
    "INSUFFICIENT_DATA": ("warning", "#B7791F"),
    "NETWORK_METADATA_EXTRACTED": ("warning", "#B7791F"),
    "APPLICATION_DATA_DECODED": ("warning", "#B7791F"),
    "APPLICATION_PAYLOAD_ENCRYPTED": ("warning", "#B7791F"),
}


def status_style(status: str) -> tuple[str, str]:
    return STATUS_STYLES.get(status, ("alert", "#8C2F39"))

# Retained as a public compatibility constant; generic limitations are not rendered.
LIMITATIONS = [
    (
        "Determinations",
        "Statuses describe what this tool could decode. 'Not decodable' does not mean that no data exists.",
        "Further laboratory analysis; add and validate a parser for the relevant format.",
    ),
    (
        "Encrypted / proprietary data",
        "Encrypted databases, archives, firmware and proprietary Bluetooth payloads are reported, not broken or guessed.",
        "Obtain keys or credentials through lawful processes; conduct vendor-protocol research.",
    ),
    (
        "Sleep",
        "Rest periods may be described only when supported by sufficient activity and physiological evidence. Sleep stages are not inferred.",
        "Decode vendor sleep records and validate against an appropriate ground-truth dataset.",
    ),
    (
        "Flash / FTL",
        "File carving may assume contiguous files; wear-levelled NAND/eMMC translation layers are not reconstructed by this report renderer.",
        "Use device-specific acquisition and validated flash translation layer reconstruction methods.",
    ),
    (
        "Clocks",
        "Device clocks may drift. Timestamps are interpreted from the supplied evidence and displayed in the selected report timezone.",
        "Record the device clock offset and reference time during acquisition.",
    ),
    (
        "Sensors",
        "Optical heart-rate and SpO2 measurements are sensor estimates and may degrade with motion, fit, skin contact or device conditions.",
        "Corroborate with independent evidence and document sensor and device limitations.",
    ),
    (
        "Validation",
        "Parser output is not automatically validated against every smartwatch model, firmware version or vendor application.",
        "Build a ground-truth corpus and conduct repeatable validation across device and software versions.",
    ),
    (
        "Legal",
        "Recording an authority/reference and a custody log does not itself establish lawful authority, admissibility or compliance.",
        "Obtain appropriate legal review and follow applicable privacy, evidence-handling and disclosure requirements.",
    ),
]

NAVY = "#1F3A5F"
TEAL = "#2A7F8E"
STEEL = "#5B7DB1"
INK = "#263445"
MUTED = "#5A6578"
SOFT = "#F6F8FB"
BORDER = "#D5DCE8"
RED = "#8C2F39"
GREEN = "#2F6B3A"
AMBER = "#B7791F"


def _e(value: Any) -> str:
    """HTML-escape arbitrary values, displaying missing values as an en dash."""
    if value is None:
        return "–"
    try:
        if pd.isna(value):
            return "–"
    except (TypeError, ValueError):
        pass
    return escape(str(value))


def _frame(value: Any) -> pd.DataFrame:
    if isinstance(value, pd.DataFrame):
        return value.copy()
    if value is None:
        return pd.DataFrame()
    try:
        return pd.DataFrame(value)
    except (TypeError, ValueError):
        return pd.DataFrame()


def _table(value: Any, *, max_rows: int | None = None, empty: str = "Not available for this evidence.") -> str:
    df = _frame(value)
    if df.empty:
        return f'<p class="muted empty">{_e(empty)}</p>'
    if max_rows is not None and len(df) > max_rows:
        df = df.head(max_rows)
    headers = "".join(f"<th>{_e(c)}</th>" for c in df.columns)
    rows = []
    for row in df.itertuples(index=False, name=None):
        rows.append("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in row) + "</tr>")
    return (
        '<div class="table-wrap"><table><thead><tr>' + headers +
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def _section(number: int, title: str, subtitle: str = "") -> str:
    sub = f'<p class="section-subtitle">{_e(subtitle)}</p>' if subtitle else ""
    return (
        f'<section class="report-section" id="section-{number}">'
        f'<h2><span>{number}</span>{_e(title)}</h2>{sub}'
    )


def _figure(insights: dict, name: str, alt: str) -> str:
    """Embed a shared insights PNG directly in the HTML report."""
    try:
        payload = insights["fig"](name)
    except (KeyError, TypeError, ValueError):
        payload = None
    if not payload:
        return ""
    encoded = base64.b64encode(payload).decode("ascii")
    return (
        '<figure class="chart">'
        f'<img src="data:image/png;base64,{encoded}" alt="{_e(alt)}">'
        f'<figcaption>{_e(alt)}</figcaption></figure>'
    )


def _date_range(values: Any) -> str:
    if values is None or len(values) == 0:
        return "Not recorded"
    timestamps = pd.to_datetime(pd.Series(values), errors="coerce", utc=True).dropna()
    if timestamps.empty:
        return "Not recorded"
    first = timestamps.min().strftime("%Y-%m-%d")
    last = timestamps.max().strftime("%Y-%m-%d")
    return first if first == last else f"{first} to {last}"


def _live_coverage_rows(live_acquisitions, samples, findings, outcome):
    samples = _frame(samples)
    findings = _frame(findings)
    determinations = (outcome or {}).get("determinations", []) or []
    sample_specs = {
        "Heart rate": lambda metric: metric in {"heart_rate", "heart rate"},
        "SpO2": lambda metric: metric == "spo2" or metric.startswith("spo2_"),
        "Sleep": lambda metric: "sleep" in metric,
        "Steps": lambda metric: "step" in metric,
        "Workouts": lambda metric: "workout" in metric or "exercise" in metric,
        "Stress": lambda metric: "stress" in metric,
    }
    parsed = {}
    if {"metric", "artifact"}.issubset(samples.columns):
        for category, matches in sample_specs.items():
            subset = samples.loc[
                samples["metric"].astype(str).str.lower().map(matches)
            ]
            if len(subset):
                parsed[category] = {
                    "count": len(subset),
                    "dates": _date_range(subset["ts"]) if "ts" in subset else "Not recorded",
                    "sources": sorted(set(subset["artifact"].astype(str))),
                }
    if {"category", "artifact"}.issubset(findings.columns):
        ble = findings.loc[
            findings["category"].astype(str) == "bluetooth_bond_state_change"
        ]
        if len(ble):
            parsed["BLE/pairing events"] = {
                "count": len(ble),
                "dates": _date_range(ble["key"]) if "key" in ble else "Not recorded",
                "sources": sorted(set(ble["artifact"].astype(str))),
            }

    all_files = [
        (acquisition, item)
        for acquisition in live_acquisitions
        for item in acquisition.get("files", [])
        if isinstance(item, dict)
    ]
    names_by_category = {
        category: tuple(token for token in tokens if token)
        for category, tokens in {
            "Heart rate": ("heart_rate", "heartrate", "pulse"),
            "SpO2": ("spo2", "oxygen"),
            "Sleep": ("sleep",),
            "Steps": ("steps", "step_count", "stepcount"),
            "Workouts": ("workout", "exercise"),
            "Stress": ("stress",),
            "BLE/pairing events": ("hwblelog", "bluetooth", "bond_state"),
        }.items()
    }
    unsupported_statuses = {
        "UNSUPPORTED",
        "PROPRIETARY_UNDECODED",
        "APPLICATION_PAYLOAD_ENCRYPTED",
        "ENCRYPTED_OR_LOCKED",
    }
    determinations_by_name = {
        str(item.get("artifact", "")).lower(): item
        for item in determinations
        if isinstance(item, dict)
    }
    rows = []
    categories = (
        "Heart rate",
        "SpO2",
        "Sleep",
        "Steps",
        "Workouts",
        "Stress",
        "BLE/pairing events",
        "App presence",
        "Device info",
        "Other human-related data",
    )
    for category in categories:
        value = parsed.get(category)
        category_files = []
        if category in names_by_category:
            tokens = names_by_category[category]
            category_files = [
                (acquisition, item)
                for acquisition, item in all_files
                if any(
                    token in " ".join(
                        str(item.get(key, "")) for key in ("path", "source_path")
                    ).lower()
                    for token in tokens
                )
            ]
        if category == "App presence":
            app_records = [
                app
                for acquisition in live_acquisitions
                for app in acquisition.get("app_presence", [])
                if isinstance(app, dict)
            ]
            if app_records:
                value = {
                    "count": len(app_records),
                    "dates": "Not recorded",
                    "sources": ["Acquisition preflight"],
                }
        elif category == "Device info":
            device_fields = [
                field
                for acquisition in live_acquisitions
                for field in acquisition.get("device", {}).values()
                if field not in (None, "")
            ]
            if device_fields:
                value = {
                    "count": len(device_fields),
                    "dates": "Not recorded",
                    "sources": ["Acquisition preflight"],
                }
        elif category == "Other human-related data":
            other_unparsed = []
            for determination in determinations:
                if not isinstance(determination, dict):
                    continue
                if determination.get("status") not in unsupported_statuses:
                    continue
                artifact = str(determination.get("artifact", ""))
                if artifact and not any(
                    any(token in artifact.lower() for token in tokens)
                    for tokens in names_by_category.values()
                ):
                    other_unparsed.append(artifact)
            if other_unparsed:
                category_files = [
                    (None, {"path": name}) for name in sorted(set(other_unparsed))
                ]

        if value:
            status = "PARSED"
            count = value["count"]
            date_range = value["dates"]
            sources = ", ".join(value["sources"])
            reason = ""
        else:
            determination_statuses = {
                str(
                    determinations_by_name.get(
                        Path(str(item.get("path", ""))).name.lower(), {}
                    ).get("status", "")
                )
                for _, item in category_files
            }
            if any(status in unsupported_statuses for status in determination_statuses):
                status = "PRESENT_UNPARSED"
                reason = "File present; no supported decoder produced records."
            elif category_files:
                status = "PRESENT_UNPARSED"
                reason = "Related file present; no records for this category were parsed."
            else:
                access_records = [
                    result
                    for acquisition in live_acquisitions
                    for result in acquisition.get("access_results", [])
                    if isinstance(result, dict)
                ]
                failures = {
                    str(key): str(value)
                    for acquisition in live_acquisitions
                    for key, value in acquisition.get("command_failures", {}).items()
                }
                failed_locations = [
                    location
                    for acquisition in live_acquisitions
                    for location in acquisition.get("searched_locations", [])
                    if str(location.get("status", "")).lower().startswith("failed")
                ]
                inaccessible = [
                    result
                    for result in access_records
                    if "not accessible" in str(result.get("status", "")).lower()
                    or str(result.get("status", "")).lower() == "unavailable"
                ] + [
                    location
                    for acquisition in live_acquisitions
                    for location in acquisition.get("searched_locations", [])
                    if str(location.get("status", "")).lower() == "unavailable"
                ]
                disconnected = [
                    acquisition
                    for acquisition in live_acquisitions
                    if str(acquisition.get("acquisition_status", "")).upper()
                    in {"DISCONNECTED", "ERROR", "FAILED"}
                ]
                searched_locations = [
                    item
                    for acquisition in live_acquisitions
                    for item in acquisition.get("searched_locations", [])
                ]
                searched = [
                    f"{item.get('location', 'Location')} "
                    f"({item.get('status', 'status not recorded')})"
                    for item in searched_locations
                ]
                if disconnected or failed_locations:
                    status = "ERROR"
                    reason = "; ".join(
                        str(item.get("acquisition_message") or "Acquisition failed")
                        for item in disconnected
                    ) or "; ".join(
                        f"{item.get('command') or item.get('location', 'Location')}: "
                        f"{item.get('status')}; {item.get('reason') or 'No error detail recorded'}"
                        for item in failed_locations
                    )
                elif inaccessible:
                    status = "NOT_ACCESSIBLE"
                    reason = "; ".join(
                        f"{item.get('location', 'Location')}: "
                        f"{item.get('reason') or item.get('status')}"
                        for item in inaccessible
                    )
                else:
                    if (
                        category == "App presence"
                        and not any(
                            acquisition.get("app_presence_selected")
                            for acquisition in live_acquisitions
                        )
                    ):
                        status = "NOT_SELECTED"
                        reason = "Device-context collection was not selected."
                    elif failures:
                        status = "ERROR"
                        reason = "; ".join(
                            f"{command}: {message}"
                            for command, message in sorted(failures.items())
                        )
                    elif (
                        not searched
                        and category not in {"Device info", "App presence"}
                        and not any(
                            acquisition.get("selected_options", {}).get(
                                "include_vendor_exports"
                            )
                            for acquisition in live_acquisitions
                        )
                    ):
                        status = "NOT_SELECTED"
                        reason = "Vendor export locations were not selected for search."
                    elif searched:
                        status = "NOT_FOUND"
                        reason = "Searched: " + "; ".join(sorted(set(searched)))
                    else:
                        status = "NOT_FOUND"
                        reason = "No matching records were reported by the acquisition."
            count = "Not recorded"
            date_range = "Not recorded"
            sources = ", ".join(
                str(item.get("path", "Not recorded"))
                for _, item in category_files
            ) or "Not recorded"
        rows.append(
            {
                "Category": category,
                "Status": status,
                "Record count": count,
                "Date range": date_range,
                "Source files": sources,
                "Search/access details": reason or "Not recorded",
            }
        )
    return rows


def _live_device_rows(live_acquisitions):
    rows = []
    device_labels = {
        "device_id": "Device ID",
        "manufacturer": "Manufacturer",
        "model": "Model",
        "os_version": "Operating system",
        "android_sdk": "Android SDK",
        "trusted": "ADB trusted",
        "locked": "Device locked",
        "rooted": "Rooted",
        "jailbroken": "Jailbroken",
        "backup_encrypted": "Backup encrypted",
        "wearable_os_version": "Wearable OS version",
    }
    for acquisition in live_acquisitions:
        rows.append(
            {
                "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                "Device detail": "Acquisition method",
                "Value": acquisition.get("acquisition_method", "Not recorded"),
            }
        )
        device = acquisition.get("device", {})
        for key, label in device_labels.items():
            if key in {"android_sdk"} and acquisition.get("acquisition_method") != "live_adb":
                continue
            if key in {"rooted"} and acquisition.get("acquisition_method") != "live_adb":
                continue
            if key in {"jailbroken", "backup_encrypted"} and acquisition.get(
                "acquisition_method"
            ) != "live_ios_backup":
                continue
            value = device.get(key, "Not recorded")
            rows.append(
                {
                    "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                    "Device detail": label,
                    "Value": value if value not in (None, "") else "NOT_SELECTED",
                }
            )

        options = acquisition.get("selected_options", {})
        if acquisition.get("acquisition_method") == "live_adb":
            rows.extend(
                [
                    {
                        "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                        "Device detail": "Selected ADB exports",
                        "Value": (
                            ", ".join(map(str, options.get("selected_exports", [])))
                            if options.get("selected_exports")
                            else "NOT_SELECTED"
                        ),
                    },
                    {
                        "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                        "Device detail": "Companion-app presence",
                        "Value": (
                            ", ".join(
                                f"{app.get('package') or app.get('name') or 'Not recorded'} "
                                f"(version: {app.get('version', 'Not recorded')}; "
                                f"debuggable: {app.get('debuggable', 'Not recorded')})"
                                for app in acquisition.get("app_presence", [])
                                if isinstance(app, dict)
                            )
                            if acquisition.get("app_presence")
                            else "Not found"
                            if acquisition.get("app_presence_selected")
                            else "NOT_SELECTED"
                        ),
                    },
                    {
                        "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                        "Device detail": "Device context",
                        "Value": (
                            "SELECTED"
                            if options.get("include_device_context")
                            else "NOT_SELECTED"
                        ),
                    },
                    {
                        "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                        "Device detail": "Vendor export locations",
                        "Value": (
                            "SELECTED"
                            if options.get("include_vendor_exports")
                            else "NOT_SELECTED"
                        ),
                    },
                    {
                        "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                        "Device detail": "Full device properties",
                        "Value": (
                            "COLLECTED"
                            if any(
                                "Device_Properties.txt" in str(item.get("path", ""))
                                for item in acquisition.get("files", [])
                            )
                            else "NOT_SELECTED"
                        ),
                    },
                    {
                        "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                        "Device detail": "Third-party application list",
                        "Value": (
                            "COLLECTED"
                            if any(
                                "Third_Party_Applications.txt"
                                in str(item.get("path", ""))
                                for item in acquisition.get("files", [])
                            )
                            else "NOT_SELECTED"
                        ),
                    },
                ]
            )
        else:
            rows.append(
                {
                    "Acquisition ID": acquisition.get("acquisition_id", "Not recorded"),
                    "Device detail": "Health domains",
                    "Value": (
                        "SELECTED"
                        if options.get("health_domains_only")
                        else "NOT_SELECTED"
                    ),
                }
            )
    return rows


def build_report_model(case, S, F, prof, outcome, tz, meta, R=None) -> list[dict[str, Any]]:
    """Create the evidence-driven sections shared by HTML, PDF, and dashboard."""
    meta = meta or {}
    outcome = outcome or {}
    scope = meta.get("scope")
    insights = R or build_insights(S, F, prof, tz)
    samples = insights.get("report_samples", pd.DataFrame())
    determinations = outcome.get("determinations", []) or []
    evidence = list((getattr(case, "evidence", {}) or {}).values())
    input_evidence = meta.get("input_evidence", []) or []
    files = []
    for name in [
        *(item.get("name", "") for item in input_evidence),
        *(item.get("name", "") for item in evidence),
        *(str(name) for name in meta.get("files", []) or []),
        *(item.get("artifact", "") for item in determinations),
    ]:
        if name and name not in files:
            files.append(name)

    evidence_rows = []
    for name in files:
        item = next(
            (entry for entry in input_evidence if entry.get("name") == name),
            next((entry for entry in evidence if entry.get("name") == name), {}),
        )
        determination = next(
            (entry for entry in determinations if entry.get("artifact") == name),
            {},
        )
        file_samples = samples.loc[samples["artifact"].astype(str) == name] if len(samples) else samples
        metric_names = (
            sorted({
                METRIC_LABELS.get(str(metric), (str(metric).replace("_", " ").title(), ""))[0]
                for metric in file_samples["metric"].astype(str)
            })
            if len(file_samples) else []
        )
        time_range = "Not recovered"
        if scope and not len(file_samples):
            outside_count = int(
                scope.get("outside_window_counts", {}).get(name, 0)
            )
            if outside_count:
                time_range = f"No records in this window ({outside_count:,} outside this window)"
            else:
                time_range = "No records in this window"
        if len(file_samples):
            local_times = file_samples["local"]
            time_range = (
                f"{local_times.min():%Y-%m-%d %H:%M} – "
                f"{local_times.max():%Y-%m-%d %H:%M}"
            )
        evidence_rows.append({
            "Input file": name,
            "Extension": Path(name).suffix.lower() or "none",
            "Detected format": determination.get("kind", "not identified"),
            "File size (bytes)": item.get("bytes", "not recorded"),
            "Recovered categories": ", ".join(metric_names) if metric_names else "None",
            "Valid records": len(file_samples),
            "Available timestamp range": time_range,
            "Parsing status": str(determination.get("status", "NOT_PROCESSED")).replace("_", " "),
        })
    if not evidence_rows:
        evidence_rows.append({
            "Input file": "No input file recorded",
            "Extension": "–",
            "Detected format": "–",
            "File size (bytes)": "–",
            "Recovered categories": "None",
            "Valid records": 0,
            "Available timestamp range": "–",
            "Parsing status": "No evidence was processed",
        })

    overview_tables = [("Input and parsing summary", pd.DataFrame(evidence_rows))]
    if isinstance(F, pd.DataFrame) and {"category", "key", "value"}.issubset(F.columns):
        device_information = (
            F.loc[F["category"] == "device", [column for column in ("key", "value", "artifact") if column in F.columns]]
            .drop_duplicates()
            .rename(columns={"key": "Recovered field", "value": "Recovered value", "artifact": "Source file"})
        )
        if len(device_information):
            overview_tables.append(("Recovered device information", device_information))
        export_metadata = (
            F.loc[
                F["category"] == "export_metadata",
                [
                    column
                    for column in ("key", "value", "artifact")
                    if column in F.columns
                ],
            ]
            .drop_duplicates()
            .rename(
                columns={
                    "key": "Export field",
                    "value": "Recovered value",
                    "artifact": "Source file",
                }
            )
        )
        if len(export_metadata):
            overview_tables.append(("Recovered export metadata", export_metadata))
        manifest_checks = (
            F.loc[
                F["category"] == "manifest_reconciliation",
                [
                    column
                    for column in ("key", "value", "artifact")
                    if column in F.columns
                ],
            ]
            .drop_duplicates()
            .rename(
                columns={
                    "key": "Metric",
                    "value": "Count comparison",
                    "artifact": "Manifest file",
                }
            )
        )
        if len(manifest_checks):
            overview_tables.append(
                ("Archive manifest cross-checks", manifest_checks)
            )

    overview_paragraphs = []
    if scope:
        overview_paragraphs.append(
            f"Scoped analysis: {scope.get('participant_text', 'supplied scope label')}; "
            "inclusive timestamp range "
            f"{scope['start_local']} through {scope['end_local']} "
            f"({scope['timezone']}). Statistics, observations, and visualisations "
            "use only recovered records in this range. Untimestamped source-level "
            "metadata is retained as evidence context and is not attributed to this window."
        )
    custody = meta.get("custody_summary", {}) or {}
    custody_snapshot = custody.get("report_snapshot", {}) or {}
    custody_result = custody_snapshot.get("custody_chain_result")
    if custody_result not in {"MATCH", "MISMATCH"}:
        custody_result = "NOT_CHECKED"
    custody_rows = custody_snapshot.get("summary_rows") or [
        {
            "Case ID": "Not recorded",
            "Evidence ID": "Not recorded",
            "Examiner": "Not recorded",
            "Acquisition method": "Not recorded",
            "Acquisition time": "Not recorded",
            "Timezone": "Not recorded",
            "Source device": "Not recorded",
            "File count": "Not recorded",
            "Package inventory SHA-256 at intake": "Not recorded",
            "Package inventory SHA-256 before analysis": "Not recorded",
            "Package inventory SHA-256 at report generation": "Not recorded",
            "Result": "NOT_CHECKED",
            "Custody log entries": "Not recorded",
        }
    ]
    custody_file_rows = custody_snapshot.get("file_rows") or [
        {
            "Evidence ID": "Not recorded",
            "Source file": "Not recorded",
            "Acquisition method": "Not recorded",
            "SHA-256 at intake": "Not recorded",
            "SHA-256 before analysis": "Not recorded",
            "SHA-256 at report generation": "Not recorded",
            "Result": "NOT_CHECKED",
        }
    ]
    sections: list[dict[str, Any]] = [
        {
            "title": "Chain of custody",
            "subtitle": (
                f"Custody-chain integrity at report generation: {custody_result}. "
                "Hash checkpoints are read from stored acquisition and custody records."
            ),
            "paragraphs": [],
            "tables": [
                ("Evidence package and custody checkpoints", pd.DataFrame(custody_rows)),
                ("Evidence file hash checkpoints", pd.DataFrame(custody_file_rows)),
            ],
            "figures": [],
        }
    ]
    live_acquisitions = meta.get("live_acquisitions", []) or custody_snapshot.get(
        "live_acquisitions", []
    )
    if live_acquisitions:
        coverage_rows = _live_coverage_rows(
            live_acquisitions, samples, F, outcome
        )
        parsed_human_categories = {
            row["Category"]
            for row in coverage_rows
            if row["Status"] == "PARSED"
            and row["Category"]
            in {"Heart rate", "SpO2", "Sleep", "Steps", "Workouts", "Stress"}
        }
        coverage_paragraphs = []
        if not parsed_human_categories:
            searched = sorted(
                {
                    str(location.get("location", "Not recorded"))
                    for acquisition in live_acquisitions
                    for location in acquisition.get("searched_locations", [])
                    if isinstance(location, dict)
                }
            )
            coverage_paragraphs.append(
                "No human-related health, activity, workout, or stress records were obtained."
            )
            coverage_paragraphs.append(
                "Locations searched: "
                + ("; ".join(searched) if searched else "Not recorded.")
            )
        sections.append(
            {
                "title": "Device summary",
                "subtitle": (
                    "Only recorded live-acquisition device details and selected "
                    "collection options are shown; unselected options are labelled."
                ),
                "paragraphs": [],
                "tables": [
                    ("Device and selected acquisition details", pd.DataFrame(
                        _live_device_rows(live_acquisitions)
                    ))
                ],
                "figures": [],
            }
        )
        sections.append(
            {
                "title": "Human-related data coverage",
                "subtitle": (
                    "Each category has one acquisition-coverage status. Parsed BLE "
                    "pairing events are metadata, not health measurements."
                ),
                "paragraphs": coverage_paragraphs,
                "tables": [("Coverage matrix", pd.DataFrame(coverage_rows))],
                "figures": [],
            }
        )
        if (
            "BLE/pairing events" in {
                row["Category"]
                for row in coverage_rows
                if row["Status"] == "PARSED"
            }
            and isinstance(F, pd.DataFrame)
            and {"category", "artifact", "key", "value"}.issubset(F.columns)
        ):
            ble_events = F.loc[
                F["category"].astype(str) == "bluetooth_bond_state_change",
                ["key", "value", "artifact"],
            ].copy()
            file_hashes = {}
            for item in custody_file_rows:
                if not isinstance(item, dict):
                    continue
                source = item.get("Source file")
                if source:
                    file_hashes[Path(str(source)).name] = item.get(
                        "SHA-256 at intake", "Not recorded"
                    )
            for item in input_evidence:
                if item.get("name") and item.get("sha256"):
                    file_hashes.setdefault(
                        Path(str(item["name"])).name, item["sha256"]
                    )
            ble_events["SHA-256"] = ble_events["artifact"].map(
                lambda name: file_hashes.get(
                    Path(str(name)).name, "Not recorded"
                )
            )
            ble_events = ble_events.rename(
                columns={
                    "key": "Timestamp",
                    "value": "Event and source lines",
                    "artifact": "Source file",
                }
            )
            sections.append(
                {
                    "title": "Parsed BLE/pairing events",
                    "subtitle": (
                        "Bond-state transitions are acquisition metadata, not "
                        "health measurements. Original timestamps and source-line "
                        "references are retained."
                    ),
                    "paragraphs": [],
                    "tables": [("Decoded events", ble_events)],
                    "figures": [],
                }
            )
    sections.append({
        "title": "Evidence overview",
        "subtitle": f"Report timezone: {tz}. Categories and timestamps below come from successfully normalized records.",
        "paragraphs": overview_paragraphs,
        "tables": overview_tables,
        "figures": [],
    })
    sleep_samples = samples.loc[samples["metric"] == "sleep_duration"].copy() if len(samples) else pd.DataFrame()
    if len(sleep_samples):
        if len(sleep_samples) < 7:
            sleep_rows = []
            for _, row in sleep_samples.sort_values("ts").iterrows():
                start = row["local"]
                end = start + pd.Timedelta(hours=float(row["value"]))
                sleep_rows.append({
                    "Start": start.strftime("%Y-%m-%d %H:%M"),
                    "End": end.strftime("%Y-%m-%d %H:%M"),
                    "Duration (hours)": round(float(row["value"]), 2),
                })
            sleep_table = ("Sleep sessions", pd.DataFrame(sleep_rows))
            sections.append({
                "title": "Sleep",
                "subtitle": f"{len(sleep_samples)} recorded sleep-session value(s); no sleep stages are inferred.",
                "paragraphs": [],
                "tables": [sleep_table],
                "figures": [],
            })
        else:
            sections.append({
                "title": "Sleep",
                "subtitle": f"{len(sleep_samples)} recorded sleep-session values; no sleep stages are inferred.",
                "paragraphs": [],
                "tables": [],
                "figures": [],
            })

    spo2_samples = samples.loc[samples["metric"] == "spo2"].copy() if len(samples) else pd.DataFrame()
    if len(spo2_samples):
        if len(spo2_samples) < 7:
            spo2_table = pd.DataFrame([
                {
                    "Timestamp": row["local"].strftime("%Y-%m-%d %H:%M"),
                    "SpO2 (%)": round(float(row["value"]), 1),
                }
                for _, row in spo2_samples.sort_values("ts").iterrows()
            ])
            sections.append({
                "title": "SpO2",
                "subtitle": f"{len(spo2_samples)} recorded SpO2 reading(s); no medical interpretation is drawn.",
                "paragraphs": [],
                "tables": [("SpO2 readings", spo2_table)],
                "figures": [],
            })
        else:
            sections.append({
                "title": "SpO2",
                "subtitle": f"{len(spo2_samples)} recorded SpO2 readings; no medical interpretation is drawn.",
                "paragraphs": [],
                "tables": [],
                "figures": [],
            })

    figures = []
    for name in insights.get("report_figures", []):
        payload = insights["fig"](name)
        caption = insights.get("report_captions", {}).get(name)
        if payload and caption:
            figures.append({"name": name, "caption": caption})
    if figures:
        sections.append({
            "title": "Visual analysis",
            "subtitle": (
                "One graph is provided for every recovered metric; summaries describe "
                "recorded values and do not imply medical or behavioural conclusions."
            ),
            "paragraphs": [],
            "tables": [],
            "figures": figures,
        })

    observations = []
    if len(samples):
        for metric in ("heart_rate",):
            group = samples.loc[samples["metric"] == metric]
            if len(group):
                maximum = group.loc[group["value"].idxmax()]
                observations.append(
                    f"Highest recorded heart rate: {maximum['value']:g} bpm at "
                    f"{maximum['local']:%Y-%m-%d %H:%M} ({tz})."
                )
        spo2_group = samples.loc[samples["metric"] == "spo2"]
        if len(spo2_group):
            minimum = spo2_group.loc[spo2_group["value"].idxmin()]
            maximum = spo2_group.loc[spo2_group["value"].idxmax()]
            observations.append(
                f"Recorded SpO2 range: {minimum['value']:g}% at "
                f"{minimum['local']:%Y-%m-%d %H:%M} to "
                f"{maximum['value']:g}% at "
                f"{maximum['local']:%Y-%m-%d %H:%M} ({tz}); "
                f"{len(spo2_group)} reading(s)."
            )
        sleep_group = samples.loc[samples["metric"] == "sleep_duration"]
        if len(sleep_group):
            minimum = sleep_group.loc[sleep_group["value"].idxmin()]
            maximum = sleep_group.loc[sleep_group["value"].idxmax()]
            observations.append(
                f"Recorded sleep-session duration range: {minimum['value']:g} hours at "
                f"{minimum['local']:%Y-%m-%d %H:%M} to "
                f"{maximum['value']:g} hours at "
                f"{maximum['local']:%Y-%m-%d %H:%M} ({tz}); "
                f"{len(sleep_group)} session(s)."
            )
        daily = insights.get("report_daily", pd.DataFrame())
        if len(daily):
            peak = daily.loc[daily["Recorded steps"].idxmax()]
            observations.append(
                f"Highest per-date recorded step value: {peak['Recorded steps']:g} steps on "
                f"{peak['Date']} ({peak['Aggregation basis']}); complete-day coverage is not established."
            )
        heart_rates = samples.loc[samples["metric"] == "heart_rate", "value"]
        if len(heart_rates):
            median = float(heart_rates.median())
            mad = float((heart_rates - median).abs().median())
            outlier_count = (
                int((ROBUST_OUTLIER_SCALE * (heart_rates - median) / mad).abs().gt(ROBUST_OUTLIER_THRESHOLD).sum())
                if mad > 0 else 0
            )
        else:
            outlier_count = 0
        if outlier_count:
            observations.append(
                f"{outlier_count} heart-rate sample(s) met the robust statistical "
                f"outlier rule (absolute robust z-score greater than {ROBUST_OUTLIER_THRESHOLD:g}); "
                "this is not a medical finding."
            )
    if observations:
        sections.append({
            "title": "Notable observations",
            "subtitle": "Direct observations and explicitly identified statistical results; no behavioural or medical conclusions are drawn.",
            "paragraphs": observations,
            "tables": [],
            "figures": [],
        })

    quality_rows = []
    sanity = outcome.get("sanity", {}) or {}
    duplicates = int(sanity.get("duplicate_samples_removed", 0) or 0)
    invalid = int(sanity.get("implausible_samples_removed", 0) or 0)
    scope_evidence_label = " (whole archive; not recalculated within the scoped window)" if scope else ""
    if duplicates:
        quality_rows.append({
            "Issue": "Exact duplicate samples removed",
            "Evidence": f"{duplicates} exact duplicate record(s) were removed before reporting{scope_evidence_label}.",
            "Handling": "One copy of each exact duplicate is retained.",
        })
    if invalid:
        quality_rows.append({
            "Issue": "Implausible measurements excluded",
            "Evidence": f"{invalid} sample(s) failed the configured plausibility checks{scope_evidence_label}.",
            "Handling": "Excluded from normalized statistics and visualizations.",
        })
    duplicate_by_metric = sanity.get("duplicate_by_metric", {}) or {}
    if duplicate_by_metric:
        details = "; ".join(
            f"{metric.replace('_', ' ')}: {int(count)}"
            for metric, count in sorted(duplicate_by_metric.items())
        )
        quality_rows.append({
            "Issue": "Excluded exact duplicates by metric",
            "Evidence": details,
            "Handling": "Reason: exact duplicate of timestamp, metric, value, device and participant identifier.",
        })
    implausible_by_metric = sanity.get("implausible_by_metric", {}) or {}
    implausible_reasons = sanity.get("implausible_reasons", {}) or {}
    if implausible_by_metric:
        details = "; ".join(
            f"{metric.replace('_', ' ')}: {int(count)} "
            f"({implausible_reasons.get(str(metric), 'outside the configured plausibility limit')})"
            for metric, count in sorted(implausible_by_metric.items())
        )
        quality_rows.append({
            "Issue": "Excluded implausible records by metric",
            "Evidence": details,
            "Handling": "Reason: metric-specific plausibility limits; excluded records are absent from all downstream analysis.",
        })
    conflicts = insights.get("report_conflicts", {})
    timestamp_conflicts = int(conflicts.get("timestamp_groups", 0) or 0)
    daily_conflicts = int(conflicts.get("daily_total_dates", 0) or 0)
    if timestamp_conflicts:
        quality_rows.append({
            "Issue": "Conflicting values at the same timestamp",
            "Evidence": f"{timestamp_conflicts} metric/device timestamp group(s) contain different values.",
            "Handling": "Conflicts remain visible in sample statistics and heart-rate points; affected records are excluded from derived daily and hourly aggregates.",
        })
    if daily_conflicts:
        quality_rows.append({
            "Issue": "Conflicting daily step totals",
            "Evidence": f"{daily_conflicts} date(s) contain different supplied daily totals.",
            "Handling": "Conflicting totals are excluded from the daily summary rather than added together.",
        })

    for metric, group in samples.groupby("metric", sort=True) if len(samples) else []:
        times = group["ts"].drop_duplicates().sort_values()
        intervals = times.diff().dt.total_seconds().dropna()
        intervals = intervals[intervals > 0]
        if len(intervals) < 2:
            continue
        median = float(intervals.median())
        threshold = max(GAP_MIN_SECONDS, median * GAP_MEDIAN_FACTOR)
        gaps = intervals[intervals > threshold]
        if len(gaps):
            largest = float(gaps.max())
            quality_rows.append({
                "Issue": f"Recording gaps in {metric.replace('_', ' ')} data",
                "Evidence": f"{len(gaps)} interval(s) exceeded {threshold / 60:.0f} minutes; longest was {largest / 3600:.1f} hours.",
                "Handling": "Charts show recorded observations only; gaps are not interpolated.",
            })

    issue_statuses = {
        "CORRUPT",
        "UNSUPPORTED",
        "ERROR",
        "TIMESTAMP_AMBIGUOUS",
        "PROPRIETARY_UNDECODED",
        "ENCRYPTED_OR_LOCKED",
        "MIXED_SUBJECTS",
        "NO_HUMAN_DATA",
    }
    for determination in determinations:
        status = determination.get("status", "")
        if status in issue_statuses:
            reason = "; ".join(map(str, determination.get("cannot_conclude", []) or []))
            quality_rows.append({
                "Issue": f"{determination.get('artifact', 'Input')}: {str(status).replace('_', ' ')}",
                "Evidence": determination.get("headline", "The parser could not fully process this input."),
                "Handling": reason or "No unsupported findings were generated from this input.",
            })
    for note in outcome.get("truncation_notes", []) or []:
        quality_rows.append({
            "Issue": "Input exceeded an analysis limit",
            "Evidence": str(note),
            "Handling": "Only the records within the stated limit were analysed; later records were not included.",
        })
    if not len(samples) and files and not quality_rows:
        quality_rows.append({
            "Issue": "No valid normalized records recovered",
            "Evidence": "The input did not produce valid timestamped metric samples.",
            "Handling": "No human metrics, visualizations, or behavioral findings are reported.",
        })
    if quality_rows:
        sections.append({
            "title": "Data quality and limitations",
            "subtitle": "Only issues observed in this evidence or processing run are listed.",
            "paragraphs": [],
            "tables": [("Observed issues and handling", pd.DataFrame(quality_rows))],
            "figures": [],
        })
    return sections


def _styles() -> str:
    return f"""
    :root {{ color-scheme: light; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 28px 18px 36px; background: #fff; color: {INK};
           font-family: Arial, Helvetica, sans-serif; font-size: 13px; line-height: 1.48; }}
    .page {{ max-width: 1120px; margin: 0 auto; }}
    .banner {{ background: {NAVY}; color: #fff; border-bottom: 5px solid {TEAL};
              padding: 19px 22px 16px; border-radius: 3px 3px 0 0; }}
    .banner h1 {{ margin: 0 0 3px; font-size: 25px; line-height: 1.2; }}
    .banner .meta {{ color: #c5d4e8; font-size: 11px; }}
    .case-meta {{ color: {MUTED}; font-size: 11px; margin: 12px 2px 22px; }}
    .report-section {{ margin: 22px 0 27px; page-break-inside: auto; }}
    h2 {{ color: {NAVY}; font-size: 19px; margin: 0 0 9px; padding: 0 0 7px;
          border-bottom: 2px solid {TEAL}; display: flex; gap: 9px; align-items: baseline; }}
    h2 span {{ font-weight: 700; }}
    h3 {{ color: {NAVY}; font-size: 14px; margin: 16px 0 7px; }}
    .section-subtitle, .muted {{ color: {MUTED}; font-size: 11px; margin: 0 0 9px; }}
    .empty {{ padding: 8px 0; }}
    .conclusion {{ background: {SOFT}; border-left: 6px solid {GREEN}; padding: 12px 15px;
                   margin: 7px 0 13px; }}
    .conclusion.warning {{ border-left-color: {AMBER}; }}
    .conclusion.alert {{ border-left-color: {RED}; }}
    .conclusion strong {{ display: block; color: #17212d; font-size: 13px; margin-bottom: 3px; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 3px;
                 margin: 9px 0 13px; }}
    .kpi {{ background: {SOFT}; border-left: 4px solid {NAVY}; padding: 10px 12px; min-height: 63px; }}
    .kpi-value {{ color: {NAVY}; font-size: 21px; font-weight: 700; line-height: 1.25; }}
    .kpi-label {{ color: {MUTED}; font-size: 10px; margin-top: 3px; }}
    .table-wrap {{ overflow-x: auto; margin: 8px 0 13px; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 10px; table-layout: auto; }}
    th {{ background: {NAVY}; color: #fff; text-align: left; font-weight: 700; padding: 7px 8px; }}
    td {{ border: 1px solid {BORDER}; padding: 6px 8px; vertical-align: top; overflow-wrap: anywhere; }}
    tbody tr:nth-child(even) {{ background: {SOFT}; }}
    .chart {{ margin: 13px 0 18px; page-break-inside: avoid; }}
    .chart img {{ display: block; max-width: 100%; height: auto; margin: 0 auto; }}
    .chart figcaption {{ color: {MUTED}; font-size: 9px; text-align: center; margin-top: 3px; }}
    .not-assessed {{ background: {SOFT}; padding: 10px 14px; margin: 10px 0; }}
    .not-assessed ul {{ margin: 5px 0 0; padding-left: 19px; }}
    .footer {{ border-top: 1px solid {BORDER}; color: {RED}; font-size: 9px; font-weight: 700;
               margin-top: 35px; padding-top: 9px; }}
    .footer .right {{ float: right; color: {MUTED}; font-weight: 400; }}
    @media (max-width: 680px) {{ body {{ padding: 12px 8px; }} .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }} .banner h1 {{ font-size: 20px; }} }}
    @media print {{ body {{ padding: 0; }} .report-section {{ break-inside: auto; }}
                    .chart, .kpi-grid, table {{ break-inside: avoid; }} }}
    """


def build_report(case, S, F, prof, outcome, tz, meta, R=None) -> str:
    """Render a self-contained HTML report containing only supported sections."""
    meta = meta or {}
    outcome = outcome or {}
    overall = outcome.get("overall", {}) or {}
    insights = R or build_insights(S, F, prof, tz)
    sections = build_report_model(case, S, F, prof, outcome, tz, meta, insights)
    status = str(overall.get("status", "ANALYSIS_STATUS_UNAVAILABLE"))
    status_class, _ = status_style(status)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    case_id = getattr(case, "id", "unknown-case")
    chunks = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Smartwatch Evidence Analysis Report — {_e(case_id)}</title>",
        f"<style>{_styles()}</style></head><body><main class=\"page\">",
        '<header class="banner"><h1>Smartwatch Evidence Analysis Report</h1>',
        f'<div class="meta">{_e(case_id)} · tool v{VERSION} · generated {_e(generated)}</div></header>',
        f'<div class="conclusion {status_class}"><strong>Conclusion · {_e(status.replace("_", " "))}</strong>'
        f'{_e(overall.get("headline", "No conclusion supplied."))}</div>',
    ]
    for number, section in enumerate(sections, start=1):
        chunks.append(_section(number, section["title"], section.get("subtitle", "")))
        for paragraph in section.get("paragraphs", []):
            chunks.append(f'<p class="observation">{_e(paragraph)}</p>')
        for caption, data in section.get("tables", []):
            if caption:
                chunks.append(f"<h3>{_e(caption)}</h3>")
            chunks.append(_table(data))
        for figure in section.get("figures", []):
            chunks.append(_figure(insights, figure["name"], figure["caption"]))
        chunks.append("</section>")
    chunks.append(
        f'<footer class="footer"><span>FOR AUTHORISED OFFICIAL USE ONLY</span>'
        f'<span class="right">{_e(case_id)} · generated {_e(generated)}</span></footer>'
        "</main></body></html>"
    )
    return "\n".join(chunks)


__all__ = ["LIMITATIONS", "build_report", "build_report_model"]
