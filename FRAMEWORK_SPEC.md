# FRAMEWORK_SPEC.md — Smartwatch Evidence Analysis Framework (build contract)

**Naming (canonical):** the Python package is **`smartwatch_fw`** (repo folder name is irrelevant). Do NOT create a second package (`swf`, `swframework`…); extend `smartwatch_fw`. `python -m smartwatch_fw validate` requires adding `smartwatch_fw/__main__.py`.
**Status:** source of truth for any IDE/AI assistant working on this project. "MUST" = non-negotiable, "SHOULD" = default unless there is a written reason.
**Audience:** government / forensic reviewers. Output must be defensible, explainable, never over-claimed.

---

## 0. Goal (one paragraph)

A web tool where an examiner (1) picks the **wearable**, (2) is shown, from a **knowledge base**, every place evidence for that wearable can come from, with a short how-to for each, (3) uploads **any** file, (4) the **analysis engine** uses open-source tools to decide whether each file can be read, and if not, *exactly why* (encrypted / proprietary / locked / not in evidence / corrupt …), (5) readable data is **extracted to JSON/CSV, then normalised**, with timestamps correctly decoded, into human **activity**, **behaviour**, **timestamps** and **device state**, (6) shown on a dashboard with graphs and interpreted conclusions, and (7) downloaded as a PDF with the **same evidence-supported sections and graphs**. Sections are conditional on recovered data; anything that cannot be read ends in an explicit, evidenced "cannot conclude", never a guess.

## 1. Principles (MUST)

| # | Principle | Consequence |
|---|---|---|
| P1 | **No silent drops.** Every file, table, row and column is either used or listed with a reason code. | Add counters: rows_in, rows_used, rows_rejected{reason}. Dashboard shows them. |
| P2 | **No false positives.** Refuse rather than guess. "Not decodable" ≠ "no data exists". | Every claim needs min-data thresholds + basis + confidence; else a "NOT assessed" line. |
| P3 | **Evidence is read-only.** Hash (SHA-256) on intake; derived files are separate; hash-chained custody log. | Never edit uploads. |
| P4 | **Declare first, infer second.** Knowledge-base/context beats heuristics; every heuristic decision is logged with confidence. | A "Parsing decisions" table is part of the report. |
| P5 | **Path-agnostic discovery.** KB paths are *priors*; content (schema, values) decides. User data is NOT assumed to be in one directory. | Crawl the whole extraction, rank candidate files by content. |
| P6 | **Specific reasons.** Use the reason-code table (App. C), never "failed". | Each verdict: code, observations, what it does NOT prove, next step. |
| P7 | **Timestamp provenance.** Keep original value, epoch kind, timezone source, confidence. | See §9. |
| P8 | **Persist stages.** `raw_extract.(jsonl|csv)` → `normalized.csv` → report. | Reviewer can re-run any stage. |
| P9 | **One presentation model.** Dashboard and PDF render the same tables/figures/sections. | Never compute separately. |
| P10 | **Explain failures.** Technical errors are caught, classified by a rule table, and shown in plain language. | Optional LLM text receives error metadata only, never evidence. |

## 2. Known defects in the current code (fix first — be honest in reports)

The existing prototype (`smartwatch_fw/`) works on synthetic data and the Fitabase CSV demo, but real evidence exposes these:

| ID | Defect | Effect |
|---|---|---|
| D1 | `schema.epoch_to_utc` only knows Unix s/ms and **silently discards** dates outside 2005–2100. Apple/Cocoa seconds (≈7e8 in 2024) are read as Unix 1993 and dropped. | iPhone Health data → "nothing parsed". Violates P1. |
| D2 | SQLite parser recognises only tables with `TIMESTAMP` + heart/step-named columns (Gadgetbridge-like). | HealthKit-style entity-attribute-value layouts (type code + value joined by id) are invisible. |
| D3 | No iPhone-backup support (Manifest.db hashed names, encrypted-backup detection). | Cannot reach `healthdb_secure.sqlite`. |
| D4 | CSV mapper = regex on header names; no preamble/header detection, no unit/decimal handling, single wearer only. | Vendor CSVs with metadata rows, units in headers, or "Value" columns fail. |
| D5 | Unknown data classes are dropped, not listed. | Human activity "under different classes" is lost. |
| D6 | No knowledge base; guidelines are generic. | Examiner is not told where to look per wearable. |
| D7 | Demo button expects `heartrate_seconds_merged.csv`, `minuteStepsNarrow_merged.csv`, `dailyActivity_merged.csv` (each with `Id`) but `demo_data/` holds differently named/shaped files → `FileNotFoundError`. | Demo cannot run. |
| D8 | `tests/test_pipeline.py` imports `demo` from `smartwatch_fw` (module is now `demo_tools`); `tests/test_schema.py` is empty. | Test collection fails; no timestamp tests. |
| D9 | `ingest.py` replaced the per-surface modules with thin classes: no FIT decoder, no native btsnoop/GATT parser (needs `tshark`), firmware ingest is a stub, no carving, no Gadgetbridge-specific parser. | Capability regression vs M2–M5 targets. |
| D10 | Multi-person CSV is reported as a technical `ERROR` instead of reason `MIXED_SUBJECTS`, and is not split by `Id`. `value_1`-style columns are not recognised even when the filename says heart_rate. | User CSVs end as "nothing parsed". |
| D11 | `requirements.txt` lists unused packages (plotly, Pillow, PyYAML, scipy), omits `pytest`, uses CRLF; the zip ships a Windows `.venv`. | Dependency drift; 700 MB archive. |

## 3. Pipeline

```
S0 Knowledge base ─┐
S1 Ingestion UI ───┤  wearable → evidence-source cards (how-to) → upload (any file)
S2 Intake+Triage ──┤  hash, sniff, entropy, binwalk/7z/unblob/file → READABILITY VERDICT + reason code
S3 Unpack+Locate ──┤  recursive unpack, iPhone-backup resolver, content-based crawl → ranked candidates
S4 Parse ──────────┤  KB parsers → schema discovery → generic flatteners → binary decoders → raw_extract.jsonl/csv
S5 Timestamp engine┤  decode epochs/strings/timezones, with decision log
S6 Normalise ──────┤  canonical long tables + quality gates → normalized.csv
S7 Analyse ────────┤  activity, behaviour, device state, timeline → claims with basis/confidence
S8 Present ────────┘  dashboard == PDF (same evidence-driven sections and white-background figures; omit unsupported categories)
```

## 4. S0 — Knowledge base (KB)

Machine-readable `kb/wearables.yaml` (seed in Appendix A). Schema:

```yaml
- id: <slug>
  names: [display names / models]
  vendor: str
  companion_apps: [{os: android|ios|windows, package_or_bundle: str, status: verified|needs_verification}]
  evidence_sources:                       # each becomes a card in the UI
    - id, title, kind: device|cloud|network|phone_extraction|export|firmware|hardware
      what_it_contains: [metrics]
      locations: [{path_hint: str, note: str}]      # PRIORS ONLY (P5)
      how_to: [short steps]                          # shown as guideline
      prerequisites: [legal/auth/tools]
      blockers: [{code: reason_code, condition: str}] # known ways this source is locked
      file_signatures: [names/magic to look for]
      parsers: [parser ids]
      timestamp: {epoch: <epoch_id>, tz: utc|local|offset_column}
      status: verified|needs_verification
      source_refs: [urls]
  data_classes: {native_class_or_code: canonical_metric}   # type registry, e.g. HKQuantityTypeIdentifierStepCount: steps
  alternates: [other ways to obtain human data (cloud export, in-app export, BLE capture, third-party apps, Health Connect)]
```

Rules: (a) **Unverified KB entries MUST be shown with an "unverified" badge** and never used to assert facts. (b) KB is data, not code: adding a wearable = adding YAML + optionally a parser. (c) "Unknown / other wearable" always exists and routes to generic discovery. (d) Unknown data classes found in evidence are kept in `unmapped_classes` and listed as leads (P1, D5).

## 5. S1 — Ingestion interface

Wizard (existing design language retained): **Evidence → Source → Upload → Analysis → Results**.

1. **Evidence:** searchable list of wearable families from KB + "Unknown / other" + companion phone OS (iPhone / Android / none).
2. **Source:** KB `evidence_sources` for the chosen wearable as cards. Each card shows: what it contains, where to look (priors), numbered how-to, prerequisites/legal, **known blockers** (e.g. "unencrypted iPhone backups omit Health data"), verified/unverified badge, and accepted file hints. A final card **"Other / not listed"** accepts anything.
3. **Upload:** accept **every file type**, multiple files, zip/tar/7z/backups/folders-as-archive; show KB file hints ("look for `healthdb_secure.sqlite`"); optional provenance note and reference. No login. Save locally.
4. **Analysis:** progress log (each file: identified type → verdict).
5. **Results:** §12.

## 6. S2 — Intake and readability verdict ("is it OK to read, and if not, why?")

For **every** file run, in order, with timeouts, no shell, no stdin, never executing evidence:

1. SHA-256, size, extension (as a hint only).
2. Signature sniff (own magic table) + `file`; text vs binary; entropy profile (mean, share of blocks >7.5) and **compressibility** (zlib ratio) — incompressible + high entropy ⇒ compressed/encrypted-like.
3. Container probes: zip (encryption flag per entry), tar/gz/xz/bz2, 7z (`7z t` with dummy password; "Wrong password"/"encrypted" ⇒ locked), rar, ab (Android backup header), iPhone backup folder (Manifest.plist / Manifest.db / Info.plist).
4. SQLite probes: magic present? `PRAGMA schema_version` read-only/immutable; if magic absent **and** high entropy **and** size multiple of 1024/4096 ⇒ encrypted-database *suspect*.
5. `binwalk` (signatures; extraction in sandbox dir), `unblob` (if installed), `7z x`, `editcap` (pcapng→pcap), `exiftool` (media metadata). Missing tool ⇒ log "engine unavailable"; never skip silently.
6. Emit a **verdict per file** (Appendix C codes) with: observations list, "does not prove", next steps, confidence.

Decision rules (examples): password-protected archive ⇒ `ENCRYPTED_CONTAINER` and **stop (no password guessing)**; iPhone backup with `IsEncrypted=true` and no key ⇒ `ENCRYPTED_CONTAINER`; iPhone backup unencrypted and no Health files ⇒ `NOT_IN_EVIDENCE` (unencrypted backups omit Health data); Samsung Health DB present but unreadable as SQLite ⇒ `KEYSTORE_BOUND` (key is in Android KeyStore) — not "corrupt".

## 7. S3 — Unpack and locate

- Recursive unpack depth ≤3 with guards: path traversal, member count, total-size cap, decompression-bomb check, symlink refusal.
- **iPhone backup resolver:** read `Manifest.db` (`Files` table: fileID, domain, relativePath) to map hashed filenames → real paths; surface `HealthDomain`, app domains, etc. If `Manifest.db` is encrypted ⇒ locked (cannot resolve).
- **Android extraction resolver:** recognise `/data/data/<package>/{databases,shared_prefs,files}` trees, `adb backup` (.ab), Health Connect stores; match packages to KB `companion_apps`.
- **Content-based crawl (P5):** for every file in the extraction compute a *human-data likelihood score*: schema discovery hits (time-like + metric-like columns with plausible value ranges), KB path/name hints (prior), size/rows. Output a **ranked candidate list** shown in the UI ("Why we looked here"). Path hints raise priority but never gate.

## 8. S4 — Parsing (strong, layered, always logged)

Order of attempts per candidate (stop at first success above threshold; log all):

**L0 KB parsers** (exact, high confidence): Apple Health (`healthdb_secure.sqlite`, `export.xml`), Gadgetbridge, Fitbit Takeout/Fitabase CSV, FIT/GPX/TCX, btsnoop/pcap GATT (0x2A37 HR, 0x2A19 battery), running-app DBs (Appendix A), generic Health Connect.

Health Connect ZIP exports are analysed as one evidence bundle: sibling metric files contribute to the same wearer profile, and `extraction_result.json` metadata is cross-checked against the decoded CSV record counts. Filename-specific `value_1` columns are mapped only for recognized metrics; sleep-session durations come from their start/end timestamps, while undocumented values are retained without interpretation.

**L1 Schema discovery** (SQLite, CSV, JSON, XML) — *content, not names*:
1. Profile every column: name tokens, SQL/pandas type, null rate, min/max/median, integer-ness, monotonicity, cardinality.
2. **Time column detection:** run the timestamp engine (§9) on each candidate column; accept if ≥95% of non-null values decode into the plausible window under one epoch with sensible monotonic/cadence behaviour.
3. **Metric column detection:** name synonyms (App. D) **and** value-range plausibility (e.g. HR 25–230, steps ≥0 ints, SpO₂ 70–100). Name alone is insufficient; value alone is insufficient; require both unless KB says otherwise.
4. **Entity-attribute-value layouts** (e.g. HealthKit: `samples(data_id, data_type, start_date, end_date)` + `quantity_samples(data_id, quantity)`): detect id columns shared across tables (PRAGMA foreign_keys + name/value overlap), join, then group by the *type code* column and map codes via the KB type registry. **Resolve unknown codes by value fingerprint** (e.g. integer 30–220 at ≈1/5–60 s ⇒ HR *candidate*, confidence capped at 0.5 and labelled "inferred class"). Version-dependent code tables MUST be re-checked at runtime.
5. Interval data: preserve `ts_start` and `ts_end` (HealthKit samples are intervals).
6. Emit a **mapping proposal** (column → role, evidence, confidence). ≥0.8 auto-accept, 0.5–0.8 accept-with-warning, <0.5 ⇒ `PROPRIETARY_UNDECODED` listing candidates.

**L2 Robust generic readers**
- CSV: BOM/encoding sniff; delimiter sniff; **preamble/metadata-line skipping** (find the header row by scanning the first ~25 lines for the first row with consistent column count and mostly non-numeric tokens); units parsed from headers ("Heart Rate (bpm)"); decimal-comma/thousands handling; drop trailing "Total/Average" rows (log them); wide→long melt; multi-person detection (`Id`/`user` column with >1 value ⇒ **do not merge**: split per subject and run per subject, or refuse with reason `MIXED_SUBJECTS`).
- JSON: flatten arrays-of-records; detect record arrays by schema; key paths logged.
- XML: attribute-wise records (Apple `Record`), namespace-agnostic.

**L3 Binary decoders:** FIT (`fitparse`/`fitdecode`; FIT epoch 1989‑12‑31), btsnoop/pcap, protobuf-blob probe (optional, flagged "inferred").

**Stage artefacts (P8):** each parser writes `raw_extract.jsonl|csv` with columns: `artifact, table_or_path, row_ref, original_ts, original_value, native_class, ...`. The normaliser reads only these.

**Type registry:** maps native classes → canonical metrics (HK identifiers, numeric data_type codes, Gadgetbridge tables, Fitbit field names). Unmapped classes are kept, counted and listed.

## 9. S5 — Timestamp engine (needs real work)

Every decoded time carries: `ts_utc`, `ts_original` (raw text/number), `epoch_kind`, `tz_source` (`declared|offset_column|inferred|assumed_utc|local_naive`), `ts_confidence`.

**Candidate epochs** (Appendix B): unix s/ms/µs/ns, **Apple Cocoa/Core Data (s since 2001‑01‑01)**, WebKit/Chrome (µs since 1601), Windows FILETIME (100 ns since 1601), .NET ticks, Excel serial days, **Garmin FIT (s since 1989‑12‑31)**, HFS+ (s since 1904), ISO‑8601 (with/without offset), locale strings (`M/D/YYYY h:mm:ss AM`, `DD/MM/YYYY`, `YYYYMMDDhhmmss`).

**Algorithm**
1. If KB/context **declares** the epoch ⇒ use it (confidence 0.95) and still validate.
2. Else score every candidate on the column: plausible-window share (default 2000‑01‑01 … now+1 day; configurable), monotonic share, regular-cadence share, no future values. Pick best; if two candidates are within 10% ⇒ **`timestamp_ambiguous`: do not guess** — surface choice to the examiner, or keep both and flag results as unverified.
3. **Never drop silently:** out-of-window values are counted as `rejected_timestamp{reason}` (D1 fix).
4. **Strings:** day-first vs month-first inferred column-wise (any first field >12 proves day-first; otherwise ambiguous ⇒ flag).
5. **Timezone:** use offset columns when present (e.g. Gadgetbridge `UTC_OFFSET`); else if naive ⇒ `local_naive` and shown as such; report timezone is an explicit user choice; never convert naive local as if it were UTC without flagging.
6. **Sanity:** negative durations, duplicate timestamps with different values, clock jumps, DST gaps ⇒ logged in a "Timestamp interpretation" table (column, epoch chosen, evidence, confidence, rejects).
7. Unit tests: one fixture per epoch, plus ambiguity cases.

## 10. S6 — Normalised schema and quality gates

`samples` (long): `ts_start_utc, ts_end_utc?, metric, value, unit, subject_id, device_id, device_label, source_class (native), artifact, parser, confidence, ts_epoch_kind, ts_tz_source`.
`device_events`: `ts_utc, event` (battery, connect, sync, charging, wear_start/stop *derived*), `value`, `artifact`.
`findings`: identity (model, serial, MAC, firmware), accounts, endpoints, network hosts, provenance.
Canonical metrics: heart_rate, resting_hr, hrv, steps, distance, floors, calories_active/rest, spo2, respiratory_rate, skin_temp, stress, sleep_interval(stage), workout(type, interval), gps(lat,lon,alt,speed), battery, intensity.

Gates (counted, never silent): physiological plausibility (HR 25–230, steps/min ≤ 400 …), sentinel values (HR 0/-1/255), duplicates across routes, subject mixing, out-of-window time. Report "samples removed by gate".

## 11. S7 — Analysis (activity, behaviour, device state, timeline)

**Claim contract:** `statement, basis, min_data_required, confidence, caveat`. If min data is not met ⇒ emit a *NOT assessed* line instead. Never infer sleep **stages**; "rest block" is an inferred, low-confidence label.

- **Wear/device state:** sessions from sensor-presence gaps (>30 min); wear coverage; longest gap (cause not determinable); sampling cadence; battery; device identity; "steps-only" periods = *wear unconfirmed*. A day is **valid** only with demonstrable wear (≥10 h of HR) — otherwise activity claims exclude it.
- **Activity:** daily steps (valid days), active minutes, active hours = hours with ≥100 steps, first/last active hour, peak hour, workouts (from classes).
- **Behaviour:** typical active window, dominant period of day, weekday vs weekend (≥2 and ≥2 valid), HR still vs moving, rest block (≥3 nights, 6–14 h, HR present), excursions at rest (robust z).
- **Timeline:** timestamped events (capture start/end, highest HR + context, excursions, longest session/gap, most active day, low battery, workouts).
- **Location** (sensitive): night-time cluster = proxy only, flagged, needs corroboration.

## 12. S8 — Dashboard and PDF (identical evidence-driven sections)

The shared presentation model includes an **Evidence overview** and only adds **Recovered metrics**, **Visual analysis**, **Notable observations**, or **Data quality and limitations** when supported by recovered records or observed processing issues. It must not add empty behaviour, device-state, or generic limitation sections. The dashboard, HTML report, and PDF use the same section model, tables, and figures.
The overview shows the supplied filename, extension, detected format, file size when available, recovered categories, valid record count, timestamp range, and parsing status. Metric statistics and graphs are derived from normalized records; conflicting values remain disclosed and are excluded from affected aggregates. Unsupported inputs retain their per-file processing status without fabricated findings.
Design: white page; navy `#1F3A5F`, steel `#5B7DB1`, teal `#2A7F8E`, amber `#B7791F`, crimson `#8C2F39`; **all figures white-background**, thin axes, no 3D; banner navy with teal accent; "FOR AUTHORISED OFFICIAL USE ONLY" footer. Figures are rendered once (matplotlib PNG) and reused by dashboard and PDF.

## 13. Persistence, deployment, explainability

- Local storage `SWF_DATA_DIR/cases/<id>/{intake,derived,raw_extract,normalized.csv,outcome.json,report.pdf,custody.jsonl}`; downloadable ZIP bundle. Serverless disks are ephemeral — mount a volume or rely on the ZIP.
- Container image bundles binwalk, p7zip, file, exiftool, editcap (wireshark-common); optional unblob. Run as non-root.
- No login ⇒ **restrict access at network level** (VPN/allowlist); evidence on a public URL is a risk.
- XAI: rule table (App. C-2) for tool timeout, missing engine, unreadable DB, corrupt/locked archive, truncated record, OOM, disk full, JSON invalid, missing dependency, unsupported variant, unclassified.

## 14. Validation with the user's 2–3 CSV files

Provide a CLI and a UI path: `python -m smartwatch_fw validate a.csv b.csv [c.csv] [--expected expected.json]`.
For each file print/save a **Validation Report**: detected encoding/delimiter/header row; per column → role, evidence, confidence; **timestamp interpretation**; rows in / used / rejected{reason}; first & last timestamp; sampling cadence; metrics found; sample preview (first 5 normalised rows); verdict code. Optional `expected.json` (examiner-supplied ground truth: row count, first/last timestamp, metric list, a few spot-check rows) ⇒ automatic PASS/FAIL.
**Acceptance:** (1) zero silent drops (rows_in = used + rejected); (2) every timestamp column has a logged epoch decision; (3) human-related columns found without relying on header names alone when values are plausible; (4) if a CSV is genuinely unusable, a specific reason code is returned (never an empty result); (5) PDF == dashboard for the same case.

## 15. Milestones (do in order; each ends with tests + a short demo)

M0 Fix D1 & add timestamp engine + fixtures · M1 KB loader + ingestion UI cards · M2 Triage/verdict engine + reason codes · M3 CSV L2 reader + validate CLI on user's CSVs · M4 SQLite schema discovery (EAV) + Apple Health parser + iPhone-backup resolver · M5 Gadgetbridge/Fitbit/Garmin/Samsung routes per KB + unmapped classes · M6 Normaliser + analysis claims + parsing log in dashboard/PDF · M7 Container image + deployment notes.
**Definition of done:** all principles P1–P10 demonstrably met; test suite green; user's CSVs validated; dashboard and PDF identical in sections.

---

## Appendix A — KB seed (verify entries marked `needs_verification` before showing as fact)

```yaml
- id: apple_watch_iphone_health
  names: [Apple Watch (all), iPhone Health]
  companion_apps: [{os: ios, package_or_bundle: com.apple.Health, status: verified}]
  evidence_sources:
    - id: iphone_encrypted_backup
      title: iPhone backup (must be encrypted) → Health databases
      kind: phone_extraction
      what_it_contains: [heart_rate, steps, distance, energy, workouts, workout_routes, sleep, spo2, source(watch vs phone)]
      locations: [{path_hint: /private/var/mobile/Library/Health/healthdb_secure.sqlite, note: main data}, {path_hint: /private/var/mobile/Library/Health/healthdb.sqlite, note: data sources/devices}, {path_hint: healthdb_secure.hfd, note: high-res workout GPS (auxiliary, may be encrypted)}]
      how_to: [Create a LOCAL ENCRYPTED backup (Finder/iTunes/forensic tool), Resolve hashed names via Manifest.db (HealthDomain), Upload the backup folder as zip or the two .sqlite files]
      blockers:
        - {code: NOT_IN_EVIDENCE, condition: unencrypted backup → Health data omitted}
        - {code: ENCRYPTED_CONTAINER, condition: backup encrypted and password/key not supplied}
      parsers: [apple_healthdb]
      timestamp: {epoch: apple_cocoa, tz: utc}
      status: verified
      source_refs: [andreafortuna.org/2026/04/21/apple-watch-forensics, healthdata.ctfd.io/SQLite, github.com/christophhagen/healthdb]
    - id: apple_health_export
      title: Health app → Export All Health Data (export.xml)
      kind: export
      parsers: [apple_export_xml]
      timestamp: {epoch: iso8601_with_offset}
      status: verified
    - id: icloud_acquisition
      title: iCloud account acquisition (lawful process)
      kind: cloud
      status: verified
  data_classes_note: >
    Tables: samples(data_id, data_type, start/end dates) joined to quantity_samples / category_samples by data_id; objects/data_provenances link to sources.
    Numeric data_type codes seen on iOS 9 research: 3 weight, 5 heart rate, 7 steps, 8 distance, 9 resting energy, 10 active energy, 12 flights, 79 workout.
    CODES CHANGE ACROSS iOS VERSIONS — resolve at runtime, keep unknown codes as unmapped classes.
  data_classes_native: {HKQuantityTypeIdentifierStepCount: steps, HKQuantityTypeIdentifierHeartRate: heart_rate, HKQuantityTypeIdentifierOxygenSaturation: spo2, HKQuantityTypeIdentifierHeartRateVariabilitySDNN: hrv, HKQuantityTypeIdentifierActiveEnergyBurned: calories_active, HKQuantityTypeIdentifierDistanceWalkingRunning: distance}

- id: gadgetbridge_bands
  names: [Mi Band, Amazfit/Huami, Pebble, HPlus, ID115, others supported by Gadgetbridge]
  companion_apps: [{os: android, package_or_bundle: nodomain.freeyourgadget.gadgetbridge, status: verified}]
  evidence_sources:
    - id: gb_db_export
      title: Gadgetbridge database export / auto-export
      kind: export
      what_it_contains: [heart_rate, steps, intensity, battery, spo2, stress, resting_hr, sleep, devices]
      locations: [{path_hint: /data/data/nodomain.freeyourgadget.gadgetbridge/databases/Gadgetbridge, note: needs root/forensic extraction}, {path_hint: Settings → Auto export location, note: user-exported copy}]
      how_to: [In Gadgetbridge enable Auto export or Export DB, Upload the SQLite file (no extension), Optionally upload GPX tracks]
      parsers: [gadgetbridge_sqlite]
      timestamp: {epoch: unix_s, tz: offset_column_or_local}
      status: verified
      source_refs: [gadgetbridge.org/internals/development/data-management, r-bloggers 2020 Mi-Band-5 guide]
  tables: [DEVICE, USER, MI_BAND_ACTIVITY_SAMPLE, HUAMI_EXTENDED_ACTIVITY_SAMPLE, HUAMI_HEART_RATE_MANUAL_SAMPLE, HUAMI_HEART_RATE_MAX_SAMPLE, HUAMI_HEART_RATE_RESTING_SAMPLE, HUAMI_SPO2_SAMPLE, HUAMI_STRESS_SAMPLE, HUAMI_PAI_SAMPLE, HUAMI_SLEEP_RESPIRATORY_RATE_SAMPLE, BATTERY_LEVEL, BASE_ACTIVITY_SUMMARY, PEBBLE_HEALTH_ACTIVITY_SAMPLE, HPLUS_HEALTH_ACTIVITY_SAMPLE]
  notes: [HEART_RATE -1 or 255 = missing (also >250 implausible), one row per minute typical, RAW_KIND encodes activity/sleep kinds (device-specific; do not assume), HUAMI tables carry UTC_OFFSET]

- id: fitbit
  names: [Fitbit Charge/Inspire/Sense/Versa, Pixel Watch (Fitbit data)]
  companion_apps: [{os: android, package_or_bundle: com.fitbit.FitbitMobile, status: verified}]
  evidence_sources:
    - {id: fitbit_takeout, title: Google Takeout / Fitbit export, kind: export, parsers: [fitbit_json, generic_csv], status: needs_verification}
    - {id: fitabase_csv, title: Fitabase-style CSV (Id, Time, Value / ActivityMinute, Steps), kind: export, parsers: [generic_csv], timestamp: {epoch: us_datetime_ampm, tz: local_naive}, status: verified}
    - {id: fitbit_android_app, title: Fitbit Android app private data, kind: phone_extraction, status: needs_verification, note: literature reports HR, exercise and GPS recoverable; DB names must be confirmed per app version}

- id: garmin
  names: [Forerunner, Fenix, Venu, vivo*]
  companion_apps: [{os: android, package_or_bundle: com.garmin.android.apps.connectmobile, status: verified}]
  evidence_sources:
    - {id: garmin_usb, title: Watch storage over USB (GARMIN/Activity/*.fit, Monitor, Sleep), kind: device, parsers: [fit], timestamp: {epoch: garmin_fit}, status: needs_verification}
    - {id: garmin_connect_app, title: Garmin Connect app data, kind: phone_extraction, what_it_contains: [daily summary, GPS, response cache, device sync cache, SpO2 charts], status: verified, source_refs: [Nunes et al. 2023 FSI:DI 47/301624]}
    - {id: garmin_export, title: Garmin Connect bulk export, kind: cloud, status: needs_verification}

- id: samsung_health
  names: [Galaxy Watch, Galaxy Fit]
  companion_apps: [{os: android, package_or_bundle: com.sec.android.app.shealth, status: verified}]
  evidence_sources:
    - id: shealth_db
      title: Samsung Health databases (private app data)
      kind: phone_extraction
      blockers: [{code: KEYSTORE_BOUND, condition: databases are encrypted; key obtained via Android KeyStore (file "aks"); raw copy is unreadable without key recovery}]
      status: verified
      source_refs: [cellebrite.com/en/decrypting-databases-using-ram-dump-health-data]
    - {id: shealth_export, title: In-app "Download personal data" (CSV), kind: export, parsers: [generic_csv], note: CSVs may start with a metadata line before the header, status: needs_verification}

- id: zepp_mi_fit
  names: [Amazfit, Mi Band via Zepp Life/Mi Fit]
  companion_apps: [{os: android, package_or_bundle: com.xiaomi.hm.health, status: needs_verification}]
  evidence_sources:
    - {id: zepp_app, title: Zepp Life app databases + XML (rooted extraction), kind: phone_extraction, what_it_contains: [HR, sleep, steps, SpO2, GPS], status: verified, source_refs: [Domingues et al. 2023 FSI:DI 45/301555]}

- id: running_apps_with_wearable_data
  names: [Strava, Nike Run Club, Runkeeper, MapMyWalk, Adidas Running, Pumatrac]
  evidence_sources:
    - {id: strava_public_fit, title: "Strava: FIT files in PUBLIC storage 'files' folder (private dir has none)", parsers: [fit], status: verified}
    - {id: nrc_db, title: "Nike Run Club: com.nike.nrc.room.database (activity, activity_moment, activity_polyline [Google polyline], activity_raw_metric)", status: verified}
    - {id: runkeeper_db, title: "Runkeeper: RunKeeper.sqlite (trips, points)", status: verified}
    - {id: mapmywalk_db, title: "MapMyWalk: workout.db timeSeries (time, distance, HR, GPS)", status: verified}
    - {id: adidas_db, title: "Adidas Running: db (session), user.db", status: verified}
    - {id: pumatrac_db, title: "Pumatrac: pumatract-db (completed_exercises, positions, heart_beat)", status: verified}
  generic_android_rule: "App data under /data/data/<package>/{databases,shared_prefs,files}; needs root or forensic extraction; check shared_prefs XML too."

- id: ble_standard_sensors
  names: [BLE heart-rate straps and any watch exposing GATT Heart Rate Service]
  evidence_sources:
    - {id: hci_snoop, title: Android Bluetooth HCI snoop log (btsnoop_hci.log) / pcap, kind: network, parsers: [btsnoop_gatt], timestamp: {epoch: btsnoop_us_since_year0}, status: verified, note: host-side log is pre-encryption; over-the-air captures of encrypted links are unreadable without keys}

- id: unknown_wearable
  names: [Unknown / other]
  evidence_sources:
    - {id: other_any, title: Any file, kind: any, parsers: [discovery], status: verified}

# TO RESEARCH BEFORE USE (no verified paths yet): Huawei Health, Polar Flow, Suunto, Coros, Withings, Oura, Whoop, Ultrahuman, Wear OS/Google Health Connect, Noise/boAt/Fire-Boltt ODM apps (Da Fit/Gloryfit/FitCloudPro), kids' GPS watches, Casio, Pebble/Core.
# Method for each: install app on test phone + generate data → extract app dir → schema-discover → record tables, epoch, tz, encryption → add entry with status verified + source note.
```

## Appendix B — Epoch table

| id | meaning | typical magnitude in 2024 |
|---|---|---|
| unix_s | s since 1970‑01‑01 | 1.7e9 |
| unix_ms / us / ns | ×1e3 / 1e6 / 1e9 | 1.7e12 / 1.7e15 / 1.7e18 |
| apple_cocoa | s since 2001‑01‑01 (Core Data / HealthKit) | 7.3e8 (**misread as Unix ⇒ 1993**) |
| webkit | µs since 1601‑01‑01 (Chrome/WebKit) | 1.3e16 |
| filetime | 100 ns since 1601‑01‑01 (Windows) | 1.3e17 |
| dotnet_ticks | 100 ns since 0001‑01‑01 | 6.4e17 |
| excel_serial | days since 1899‑12‑30 | 4.5e4 |
| garmin_fit | s since 1989‑12‑31 | 1.09e9 |
| hfs_plus | s since 1904‑01‑01 | 3.4e9 |
| btsnoop | µs since 0000‑01‑01 (subtract 0x00dcddb30f2f8000) | 6.3e16 |
| iso8601 / locale strings | text (offset optional) | — |

## Appendix C — Reason codes and diagnostics

**C-1 Verdict codes:** `READABLE`, `READABLE_PARTIAL`, `ENCRYPTED_CONTAINER` (zip/7z/backup password), `ENCRYPTED_DATABASE` (SQLCipher-like), `KEYSTORE_BOUND` (key lives on device), `LOCKED_BY_OS` (permission/immutable), `PROPRIETARY_UNDECODED` (valid container/protocol, unknown schema or payload), `OPAQUE_HIGH_ENTROPY` (compressed or encrypted, cannot tell), `NOT_IN_EVIDENCE` (e.g. unencrypted iPhone backup lacks Health), `NO_HUMAN_DATA` (decoded; system/firmware only), `CORRUPT_OR_TRUNCATED`, `UNSUPPORTED_VARIANT` (pcapng, other datalink), `MIXED_SUBJECTS`, `TIMESTAMP_AMBIGUOUS`, `INSUFFICIENT_FOR_BEHAVIOUR`, `TOOL_FAILURE`.
Each verdict object: `{artifact, code, headline, observations[], does_not_prove[], next_steps[], confidence}`.
**C-2 XAI rule table:** exception/pattern → `{title, what_happened, likely_cause, what_it_means, next_steps[], safe_to_retry}`.

## Appendix D — Metric synonyms and plausibility (starting set)

| metric | name tokens | plausible values |
|---|---|---|
| heart_rate | hr, bpm, pulse, heartrate, heart_rate, "heart rate" | 25–230 (0/-1/255 = missing) |
| steps | steps, step_count, stepcount, totalsteps, pedometer | ≥0 int, ≤400 per minute |
| distance | distance, dist, meters, km | ≥0 |
| spo2 | spo2, oxygen, o2, saturation | 70–100 (fraction 0.7–1.0 ⇒ ×100) |
| hrv | hrv, rmssd, sdnn | 5–300 ms |
| calories | kcal, calories, energy, cal | ≥0 |
| skin_temp | temp, temperature | 30–42 °C |
| battery | battery, batt | 0–100 |
| time | time, date, timestamp, ts, start, end, minute, datetime | decoded by §9, not by name alone |

## Appendix E — Suggested file map

```
smartwatch_fw/kb/wearables.yaml          smartwatch_fw/triage.py        smartwatch_fw/unpack.py (+ios_backup.py, android_tree.py)
smartwatch_fw/parse/{apple_health,gadgetbridge,fitbit,fit,btsnoop,csv_reader,sqlite_discovery,json_xml}.py
smartwatch_fw/timeutil.py (epochs, tz, tests)   smartwatch_fw/normalize.py   smartwatch_fw/analyse.py   smartwatch_fw/insights.py (shared model)
smartwatch_fw/report_pdf.py   desktop/main.py   smartwatch_fw/validate.py (CLI)   tests/
```

## Appendix F — Sources consulted (public)

Apple Health DB: healthdata.ctfd.io/SQLite · github.com/christophhagen/healthdb · andreafortuna.org Apple Watch forensics (2026) · DFRWS APAC 2024 "Provenance of Apple Health data" · HITB 2018 (Katalov) · Sarah Edwards "iOS of Sauron". Android apps: Nunes/Domingues/Frade, Future Internet 16(9):304 (2024) · Hutchinson et al., Appl. Sci. 12(19):9747 (2022) · Domingues et al., Zepp Life, FSI:DI 45 (2023) · Gadgetbridge data-management docs · R-bloggers Mi Band 5 guide · Cellebrite "Decrypting databases using RAM dump – Health data". Legal: examination requires lawful authority; this tool records but does not decide lawfulness; privacy law applies to location and health data.
