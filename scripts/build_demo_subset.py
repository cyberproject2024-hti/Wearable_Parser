"""Create a compact demo-data bundle for the frozen desktop build.

The full ``demo_data`` folder is ~50 MB, almost entirely a multi-participant
Fitbit minute-steps export. The 1-click demo only ever analyses a single
participant (see ``smartwatch_fw.demo_tools.prepare_fitbit_demo``), so this
script keeps exactly that participant's rows. Because the selection rule is
deterministic, running the demo on the subset produces the same case as
running it on the full data.

Usage: python scripts/build_demo_subset.py [SOURCE_DIR] [OUTPUT_DIR]
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from smartwatch_fw.demo_tools import _subject_column  # noqa: E402


def build_demo_subset(source_dir: str | Path, output_dir: str | Path) -> Path:
    source_dir = Path(source_dir)
    output_dir = Path(output_dir)
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True)

    sources = sorted(source_dir.glob("*.csv"))
    if not sources:
        raise FileNotFoundError(f"No demo CSV files found in {source_dir}")

    identified = [(path, _subject_column(path)) for path in sources]
    with_subject = [(path, column) for path, column in identified if column]

    selected_id: str | None = None
    if with_subject:
        # Mirror prepare_fitbit_demo's deterministic participant selection.
        counts = [
            pd.read_csv(path, usecols=[column])[column].value_counts()
            for path, column in with_subject
        ]
        shared = set(counts[0].index)
        for item in counts[1:]:
            shared.intersection_update(item.index)
        if not shared:
            raise ValueError("Demo files do not share a participant ID.")
        selected_id = str(
            min(shared, key=lambda v: (-int(counts[0].get(v, 0)), str(v)))
        )

    for path, column in identified:
        destination = output_dir / path.name
        if column is None:
            shutil.copy2(path, destination)
            continue
        first = True
        for chunk in pd.read_csv(path, chunksize=200_000):
            selected = chunk.loc[chunk[column].astype(str) == selected_id]
            if selected.empty:
                continue
            selected.to_csv(destination, mode="w" if first else "a", header=first, index=False)
            first = False
    return output_dir


if __name__ == "__main__":
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "demo_data"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "build" / "demo_bundle"
    result = build_demo_subset(src, out)
    total = sum(p.stat().st_size for p in result.iterdir())
    print(f"Demo subset written to {result} ({total / 1_048_576:.1f} MB)")

