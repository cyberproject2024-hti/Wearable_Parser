# WearableParser

## Chain of custody

Each case stores a JSONL custody ledger (`custody.jsonl`). New records contain
a sequence number, action, actor, UTC timestamp, case/artifact identifiers,
JSON details, previous-entry hash and entry hash. Entries use canonical sorted
UTF-8 JSON with SHA-256. A companion `custody.jsonl.head` checkpoint detects
truncation of the ledger tail when only the ledger file is changed. Existing
legacy records remain verifiable.

Evidence is copied, never moved, to `evidence/<sha256>` and marked read-only
where the filesystem supports it. Analysis verifies the stored evidence before
and after processing and reads a temporary working copy. A mismatch is logged
and the run is refused (or its results discarded). Parsed outputs and reports
receive their own SHA-256 custody records linked to the input evidence hash,
parser version and analysis parameters.

In the desktop app, select **Verify custody chain** to see a pass/fail result,
the first broken entry and its reason. The case view also displays custody
records; the analysis view shows its per-run integrity status. The API is:

```python
from smartwatch_fw.casestore import CaseStore

store = CaseStore()
result = store.verify_chain("CASE-ID")
print(result.valid, result.first_broken_sequence, result.reason)
print("Anchor receipt valid:", store.verify_anchor("CASE-ID"))
```

`store.anchor("CASE-ID")` publishes the ledger head through the pluggable
backend interface. OpenTimestamps is not installed in the current environment,
so the built-in backend is labelled `local-demo`; its local receipt is **not**
an external timestamp proof. External timestamp anchoring can help establish
that a log head existed unchanged at the anchor time. It does **not** prove
that evidence was authentic when acquired.

Hashes and read-only attributes provide tamper evidence, not absolute
immutability: a privileged user can change files and recompute an unanchored
chain/checkpoint. Keep external anchor receipts independently when adversarial
tampering or ledger-tail deletion must be detectable. Neither hashing nor
anchoring establishes lawful authority, acquisition authenticity, admissibility,
or parser correctness.

Run the custody acceptance tests and demo from the project root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests\test_custody.py
.\.venv\Scripts\python.exe scripts\demo_custody.py
```
