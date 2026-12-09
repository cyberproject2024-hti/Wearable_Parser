"""Helpers for preparing reproducible, single-participant demo evidence."""
from __future__ import annotations

from pathlib import Path

import pandas as pd


def _subject_column(path: Path) -> str | None:
    columns = pd.read_csv(path, nrows=0).columns
    return next(
        (
            str(column)
            for column in columns
            if str(column).strip().casefold() in {"id", "user", "user_id", "userid"}
        ),
        None,
    )


def prepare_fitbit_demo(
    source_dir: str | Path,
    output_dir: str | Path,
) -> tuple[str, list[Path], list[Path], list[Path]]:
    """Create derived CSVs for one participant supported by available demo files.

    Files without a participant identifier are excluded when identified files
    are available; their subject cannot be established and they must not be
    combined with the selected participant's records.
    """
    source_dir = Path(source_dir)
    output_dir = Path(output_dir)
    sources = sorted(source_dir.rglob("*.csv"))
    if not sources:
        raise FileNotFoundError(f"No Fitbit demo CSV files were found in {source_dir}")

    identified_sources = [(path, _subject_column(path)) for path in sources]
    with_subject = [(path, column) for path, column in identified_sources if column]
    if with_subject:
        sources = [path for path, _ in with_subject]
        unlabelled = sorted(path.name for path, column in identified_sources if not column)
    elif len(sources) == 1:
        unlabelled = []
    else:
        raise ValueError(
            "Fitbit demo files have no participant identifiers and cannot be "
            "safely combined into a single-person demo."
        )

    participant_counts = []
    subject_columns = []
    for path in sources:
        column = _subject_column(path)
        if column is None:
            raise ValueError(f"Fitbit demo file has no participant identifier: {path.name}")
        ids = pd.read_csv(path, usecols=[column])[column].value_counts()
        if ids.empty:
            raise ValueError(f"Fitbit demo file has no participant records: {path.name}")
        participant_counts.append(ids)
        subject_columns.append(column)

    shared_ids = set(participant_counts[0].index)
    for counts in participant_counts[1:]:
        shared_ids.intersection_update(counts.index)
    if not shared_ids:
        raise ValueError("Fitbit demo files do not share a participant ID.")

    participant_id = min(
        shared_ids,
        key=lambda value: (-int(participant_counts[0].get(value, 0)), str(value)),
    )
    selected_id = str(participant_id)
    output_dir.mkdir(parents=True, exist_ok=True)
    derived_files = []

    for source, subject_column in zip(sources, subject_columns):
        destination = output_dir / source.name
        rows_written = 0
        first_chunk = True
        for chunk in pd.read_csv(source, chunksize=100_000):
            selected = chunk.loc[chunk[subject_column].astype(str) == selected_id]
            if selected.empty:
                continue
            selected.to_csv(destination, mode="w" if first_chunk else "a", header=first_chunk, index=False)
            rows_written += len(selected)
            first_chunk = False
        if not rows_written:
            raise ValueError(f"No records for participant {selected_id} in {source.name}")
        derived_files.append(destination)

    excluded_files = [path for path, column in identified_sources if not column]
    return selected_id, derived_files, sources, excluded_files
