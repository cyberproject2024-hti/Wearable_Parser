"""Create a pre-migration, deterministic characterization snapshot."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from smartwatch_fw import Analyzer, Case  # noqa: E402
from smartwatch_fw.demo_tools import prepare_fitbit_demo  # noqa: E402
from smartwatch_fw.insights import build_insights  # noqa: E402
from smartwatch_fw.report import build_report_model  # noqa: E402
from smartwatch_fw.report_pdf import build_pdf  # noqa: E402

SNAPSHOT = ROOT / "tests" / "characterization" / "baseline"
TZ = "UTC"


def _synthetic_csv(path: Path, metrics: set[str]) -> None:
    start = datetime(2026, 1, 1)
    rows = []
    for minute in range(5 * 24 * 60):
        timestamp = start + timedelta(minutes=minute)
        row = {"timestamp": timestamp.isoformat()}
        if "heart_rate" in metrics:
            row["heart_rate"] = 58 if timestamp.hour < 7 or timestamp.hour >= 22 else 78
        if "steps" in metrics:
            row["steps"] = 15 if 8 <= timestamp.hour < 20 else 0
        rows.append(row)
    pd.DataFrame(rows).to_csv(path, index=False)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _json_value(value):
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_json_value(item) for item in value]
    if isinstance(value, Path):
        return value.name
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    return value


def _write_run(name: str, inputs: list[Path], root: Path, case: Case | None = None) -> dict:
    output = SNAPSHOT / name
    output.mkdir(parents=True, exist_ok=True)
    case = case or Case(f"CHAR-{name.upper()}", "characterization", "baseline", root / "cases")

    outcome, samples, findings, profile = Analyzer(case, "cloud", TZ).run(inputs)
    meta = {
        "case_id": case.id,
        "family": "Synthetic characterization" if name != "fitbit_demo" else "Fitbit / Google Pixel Watch",
        "interface": "cloud",
        "files": [path.name for path in inputs],
        "input_evidence": [
            {
                "name": item["name"],
                "bytes": item["bytes"],
                "sha256": item["sha256"],
            }
            for path in inputs
            if (item := case.evidence.get(str(path.resolve()))) is not None
        ],
        "status": outcome["overall"]["status"],
        "headline": outcome["overall"]["headline"],
        "tz": TZ,
    }

    with (output / "samples.csv.gz").open("wb") as stream:
        with gzip.GzipFile(fileobj=stream, mode="wb", mtime=0) as compressed:
            compressed.write(samples.to_csv(index=False).encode("utf-8"))
    findings.to_csv(output / "findings.csv", index=False)
    (output / "outcome.json").write_text(
        json.dumps(_json_value(outcome), indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )

    insights = build_insights(samples, findings, profile, TZ)
    report_case = SimpleNamespace(id=case.id, evidence=case.evidence)
    sections = build_report_model(
        report_case, samples, findings, profile, outcome, TZ, meta, insights
    )
    table_dir = output / "report_tables"
    table_dir.mkdir(exist_ok=True)
    serialized_sections = []
    for section_number, section in enumerate(sections, start=1):
        tables = []
        for table_number, (caption, frame) in enumerate(section.get("tables", []), start=1):
            filename = f"section_{section_number:02d}_table_{table_number:02d}.csv"
            frame.to_csv(table_dir / filename, index=False)
            tables.append({"caption": caption, "csv": f"report_tables/{filename}"})
        serialized_sections.append(
            {
                "title": section["title"],
                "subtitle": section.get("subtitle", ""),
                "paragraphs": section.get("paragraphs", []),
                "tables": tables,
                "figures": section.get("figures", []),
            }
        )
    (output / "report_model.json").write_text(
        json.dumps(_json_value(serialized_sections), indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )

    pdf = build_pdf(case, samples, findings, profile, outcome, TZ, meta, insights)
    page_count = len(re.findall(rb"/Type\s*/Page\b", pdf))
    if page_count == 0:
        raise RuntimeError(f"Could not determine PDF page count for {name}")
    model = {
        "overall_status": outcome["overall"]["status"],
        "samples": len(samples),
        "findings": len(findings),
        "report_sections": len(sections),
        "report_figures": [figure["name"] for section in sections for figure in section.get("figures", [])],
        "pdf_page_count": page_count,
    }
    return model


def main() -> None:
    global SNAPSHOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=SNAPSHOT,
        help="new output directory (must not already exist)",
    )
    args = parser.parse_args()
    SNAPSHOT = args.output.resolve()
    if SNAPSHOT.exists():
        raise FileExistsError(f"Refusing to overwrite an existing snapshot: {SNAPSHOT}")
    SNAPSHOT.mkdir(parents=True)

    with tempfile.TemporaryDirectory(prefix="wearable-parser-characterization-") as temporary:
        temp_root = Path(temporary)
        synthetic = temp_root / "synthetic"
        synthetic.mkdir()
        scenarios = {
            "heart_rate_only": {"heart_rate"},
            "steps_only": {"steps"},
            "heart_rate_and_steps": {"heart_rate", "steps"},
        }
        summary = {}
        for name, metrics in scenarios.items():
            fixture = synthetic / f"{name}.csv"
            _synthetic_csv(fixture, metrics)
            summary[name] = _write_run(name, [fixture], temp_root / name)

        demo_source = ROOT / "demo_data"
        demo_case = Case(
            "CHAR-FITBIT-DEMO", "characterization", "baseline", temp_root / "demo"
        )
        _, demo_files, demo_sources, _ = prepare_fitbit_demo(
            demo_source, demo_case.root / "intake" / "demo_single_participant"
        )
        for source in demo_sources:
            demo_case.add_evidence(source, "cloud")
        demo_case.log(
            "demo_single_participant_filter",
            note="Only records carrying the selected participant identifier were analysed.",
        )
        summary["fitbit_demo"] = _write_run(
            "fitbit_demo", demo_files, temp_root / "fitbit_demo_run", demo_case
        )

    (SNAPSHOT / "manifest.json").write_text(
        json.dumps(
            {
                "snapshot": "pre-desktop-migration",
                "timezone": TZ,
                "scenarios": summary,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
