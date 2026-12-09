"""Demonstrate ingest integrity, analysis checks, local anchoring, and tamper detection."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from smartwatch_fw import EvidenceIntegrityError
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.service import run_analysis


def main() -> None:
    with TemporaryDirectory(prefix="wearable-custody-demo-") as directory:
        root = Path(directory)
        store = CaseStore(root / "cases")
        case = store.create_case("custody-demo", "demo examiner", "demo")
        evidence = root / "heart_rate.csv"
        evidence.write_text(
            "timestamp,heart_rate\n2024-01-01T08:00:00Z,70\n",
            encoding="utf-8",
        )
        item = case.add_evidence(evidence)
        print(f"INGEST SHA-256: {item['sha256']}")
        print(f"Read-only CAS file: {item['stored_path']}")

        run_analysis(case, [evidence], "Demo family", "cloud", "UTC")
        phases = [
            event["details"]["phase"]
            for event in store.custody(case.id)
            if event["action"] == "VERIFIED"
        ]
        print(f"Analysis integrity phases: {', '.join(phases)}")
        print(f"Chain verifies: {store.verify(case.id)}")

        store.anchor(case.id)
        print(f"Local demo anchor verifies: {store.verify_anchor(case.id)}")
        print("Note: local demo anchoring is not an external timestamp proof.")

        stored = Path(item["stored_path"])
        os.chmod(stored, stat.S_IREAD | stat.S_IWRITE)
        tampered = bytearray(stored.read_bytes())
        tampered[0] ^= 1
        stored.write_bytes(tampered)
        try:
            run_analysis(case, [evidence], "Demo family", "cloud", "UTC")
        except EvidenceIntegrityError as error:
            print(f"Tampered evidence refused: {error}")
        print(
            "Mismatch logged:",
            any(event["action"] == "MISMATCH" for event in store.custody(case.id)),
        )

        ledger = case.root / "custody.jsonl"
        entries = ledger.read_text(encoding="utf-8").splitlines()
        first = json.loads(entries[0])
        first["action"] = "tampered"
        entries[0] = json.dumps(first)
        ledger.write_text("\n".join(entries) + "\n", encoding="utf-8")
        result = store.verify_chain(case.id)
        print(
            f"Tampered chain verifies: {result.valid}; "
            f"first broken entry: {result.first_broken_sequence} ({result.reason})"
        )


if __name__ == "__main__":
    main()
