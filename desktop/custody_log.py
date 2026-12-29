from __future__ import annotations

from typing import Any


def format_custody_activity(events: list[dict[str, Any]]) -> str:
    lines = []
    for event in events:
        action = str(event.get("action", ""))
        details = event.get("details", {})
        if not isinstance(details, dict):
            continue
        if action == "EVIDENCE_HASH_CHECK":
            result = str(details.get("result", "UNKNOWN"))
            if result == "UNCHANGED":
                continue
            label = (
                f"Evidence hash {result.lower()}: "
                f"{details.get('artifact_id', 'unknown evidence')} "
                f"({details.get('check_location', 'file')})"
            )
            expected = str(details.get("expected_sha256") or "")
            actual = str(details.get("actual_sha256") or "")
            if expected or actual:
                label += (
                    f" - expected {expected[:12] or 'missing'}, "
                    f"found {actual[:12] or 'missing'}"
                )
        elif action == "EVIDENCE_ADDED":
            name = details.get("name", details.get("artifact_id", "evidence"))
            label = f"Evidence uploaded: {name}"
        elif action == "ANALYSIS_STARTED":
            label = "Forensic analysis started"
        elif action == "analysis_complete":
            label = "Forensic analysis completed"
        elif action == "TRIAGE_WINDOW_TOGGLED":
            state = "checked on" if details.get("checked") else "checked off"
            label = f"Artefact triage time window {state}"
        elif action == "TRIAGE_WINDOW_APPLIED":
            label = (
                "Artefact triage window applied: "
                f"{details.get('start_local', 'unknown')} through "
                f"{details.get('end_local', 'unknown')}"
            )
        elif action == "TRIAGE_WINDOW_CLEARED":
            label = "Artefact triage time window cleared"
        elif action == "REPORT_OPEN":
            result = "opened" if details.get("result") == "OPENED" else "open failed"
            label = f"{details.get('report_format', 'Report')} report {result}"
        elif action == "REPORT_PDF_DOWNLOADED":
            label = f"PDF downloaded: {details.get('artifact_id', 'report.pdf')}"
        elif action == "MANUAL_VERIFICATION":
            label = "Custody chain manually verified"
        elif action == "MISMATCH":
            label = (
                f"Evidence hash changed during {details.get('phase', 'verification')}: "
                f"{details.get('artifact_id', 'unknown evidence')}"
            )
        else:
            continue

        timestamp = str(event.get("timestamp", "time unavailable"))
        timestamp = timestamp.replace("T", " ")[:19]
        if action == "EVIDENCE_HASH_CHECK":
            lines.append(f"{timestamp}Z  {label}")
            continue
        integrity = details.get("evidence_integrity")
        checked = details.get("evidence_checked")
        if integrity:
            label += f" - evidence hashes {integrity.lower()}"
            if checked is not None:
                label += f" ({checked} checks)"
        elif action == "EVIDENCE_ADDED":
            label += " - source and preserved hashes checked at upload"
        lines.append(f"{timestamp}Z  {label}")

    if not lines:
        return "No tracked activity has been recorded."
    return "\n".join(lines[-15:])
