"""Analysis pipeline: identify -> unpack -> decode -> DETERMINE. Every artefact ends with an explicit, evidenced status.
The system never infers behaviour from data it could not decode."""
import json, re, tempfile
from pathlib import Path
import pandas as pd
from . import EvidenceIntegrityError
from . import engines as E
from .explain import diagnose
from .ingest import (
    bluetooth,
    capture_analyzer,
    companion,
    firmware,
    hardware,
    hw_ble_log,
    network,
    storage,
)
from .profile import (
    PLAUSIBILITY_LIMITS,
    build_profile,
    build_report_headline,
)
from .schema import Result, epoch_to_utc
from .tools import AnalysisCancelled
from .timeutil import TimestampAmbiguousError

STATUS = {"DATA_EXTRACTED": "Human-related data extracted", "ENCRYPTED_OR_LOCKED": "Encrypted or locked", "PROPRIETARY_UNDECODED": "Proprietary / not decodable here",
          "NO_HUMAN_DATA": "Decoded, but contains no human-related data", "UNSUPPORTED": "Unsupported or unrecognised", "CORRUPT": "Corrupt or empty",
          "MIXED_SUBJECTS": "Mixed subjects (not combined)", "TIMESTAMP_AMBIGUOUS": "Timestamp interpretation is ambiguous",
          "METADATA_EXTRACTED": "Export metadata extracted",
          "NETWORK_METADATA_EXTRACTED": "Network metadata extracted",
          "APPLICATION_DATA_DECODED": "Application data decoded",
          "APPLICATION_PAYLOAD_ENCRYPTED": "Application payload encrypted",
          "CONTAINER": "Container (contents analysed separately)",
          "ERROR": "Technical error (see explanation)"}
PRECEDENCE = ["ENCRYPTED_OR_LOCKED", "MIXED_SUBJECTS", "TIMESTAMP_AMBIGUOUS", "PROPRIETARY_UNDECODED", "UNSUPPORTED", "CORRUPT", "NO_HUMAN_DATA", "ERROR"]
MAX_DEPTH = 3
MAX_CSV_ROWS = 3_000_000
TRIAGE_EXCLUDED_SUFFIXES = {".csv", ".json", ".xlsx", ".pcap", ".pcapng"}
STRINGS_SCAN_BYTES = 4 << 20
UNBLOB_MAX_INPUT_BYTES = 256 << 20
PARTICIPANT_ID_COLUMNS = {
    "id",
    "user",
    "user_id",
    "userid",
    "participant",
    "participant_id",
    "subject",
    "subject_id",
    "person_id",
}


class MixedSubjectsError(ValueError):
    """Raised when a single-file analysis would merge multiple wearers."""


def _parse_csv_timestamps(values):
    if pd.api.types.is_numeric_dtype(values):
        return epoch_to_utc(values)
    parsed = pd.to_datetime(
        values, format="%m/%d/%Y %I:%M:%S %p", utc=True, errors="coerce"
    )
    if parsed.isna().mean() > .5:
        parsed = pd.to_datetime(values, utc=True, errors="coerce", format="mixed")
    return parsed


def parse_csv(p, res, delimiter=",", vendor="csv"):
    """Map supported delimited-text aliases and documented wearable exports."""
    def read_csv(row_limit):
        columns = pd.read_csv(p, sep=delimiter, nrows=0).columns
        participant_dtypes = {
            column: "string"
            for column in columns
            if str(column).strip().lower() in PARTICIPANT_ID_COLUMNS
        }
        return pd.read_csv(p, sep=delimiter, nrows=row_limit, dtype=participant_dtypes)

    try:
        df = read_csv(MAX_CSV_ROWS + 1)
    except pd.errors.ParserError:
        df = read_csv(MAX_CSV_ROWS)
        if len(df) == MAX_CSV_ROWS:
            res.truncation_notes.append(
                f"{vendor.upper()} reached the {MAX_CSV_ROWS:,}-row analysis limit; trailing rows "
                "could not be safely validated and were not analysed."
            )
    if len(df) > MAX_CSV_ROWS:
        res.truncation_notes.append(
            f"{vendor.upper()} exceeded the {MAX_CSV_ROWS:,}-row analysis limit; later rows were not analysed."
        )
        df = df.head(MAX_CSV_ROWS)
    col = lambda rx: next((c for c in df.columns if re.search(rx, str(c).strip(), re.I)), None)
    subject_col = col(
        r"^(?:id|user|user_id|userid|participant|participant_id|subject|subject_id|person_id)$"
    )
    participant_ids = (
        df[subject_col].astype("string").str.strip()
        if subject_col
        else None
    )
    utc_time_names = (
        "start_utc",
        "timestamp_utc",
        "datetime_utc",
        "time_utc",
        "date_utc",
        "utc_timestamp",
        "end_utc",
    )
    normalized_cols = {str(column).strip().lower(): column for column in df.columns}
    utc_time_col = next(
        (normalized_cols[name] for name in utc_time_names if name in normalized_cols),
        None,
    )
    tc = utc_time_col or col(r"time|date|minute")
    value_col = next(
        (normalized_cols[name] for name in ("value_1", "value") if name in normalized_cols),
        None,
    )
    hc = col(r"heart|\bhr\b|bpm")
    daily_step_names = {"totalsteps", "total_steps", "daily_steps", "steps_total", "stepstotal"}
    daily_sc = next(
        (c for c in df.columns if re.sub(r"[\s-]", "_", str(c).strip().lower()) in daily_step_names),
        None,
    )
    sc = daily_sc or col(r"step")
    spo2_col = col(r"spo2|oxygen(?:_saturation)?")
    stem = p.stem.lower()
    if value_col and not hc and re.search(r"heart[_-]?rate", stem):
        hc = value_col
    if value_col and not sc and re.search(r"steps?", stem):
        sc = value_col
    if value_col and not spo2_col and re.search(r"spo2|oxygen", stem):
        spo2_col = value_col

    sleep_file = re.search(r"(?:^|[_-])sleep(?:[_-]|$)", stem) is not None
    if sleep_file:
        start_col = normalized_cols.get("start_utc") or normalized_cols.get("start_time")
        end_col = normalized_cols.get("end_utc") or normalized_cols.get("end_time")
        if start_col and end_col:
            starts = _parse_csv_timestamps(df[start_col])
            ends = _parse_csv_timestamps(df[end_col])
            duration_hours = (ends - starts).dt.total_seconds() / 3600
            res.bulk(
                starts,
                "sleep_duration",
                duration_hours,
                surface="other",
                artifact=p.name,
                vendor="health-connect-csv",
                conf=.8,
                participant_ids=participant_ids,
            )
            if value_col:
                res.f(
                    "unmapped_source_field",
                    value_col,
                    "Vendor value retained as uninterpreted source data.",
                    surface="other",
                    artifact=p.name,
                    vendor="health-connect-csv",
                    conf=.8,
                )
            return True

    if not tc or not (hc or sc or spo2_col):
        return False
    t = _parse_csv_timestamps(df[tc])
    for c, m in (
        (hc, "heart_rate"),
        (sc, "steps_daily" if daily_sc else "steps"),
        (spo2_col, "spo2"),
    ):
        if c:
            res.bulk(
                t,
                m,
                df[c],
                surface="other",
                artifact=p.name,
                vendor=vendor,
                conf=.6,
                participant_ids=participant_ids,
            )
    return True


def parse_health_connect_manifest(p, res):
    """Record the supported Health Connect extraction manifest without guessing metrics."""
    try:
        manifest = json.loads(Path(p).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(manifest, dict):
        return False
    metrics = manifest.get("metrics")
    if (
        manifest.get("schema_version") != 2
        or manifest.get("layer") != "health_connect"
        or not isinstance(metrics, dict)
    ):
        return False

    for key in (
        "layer",
        "case_id",
        "device_timezone",
        "started_at_utc",
        "finished_at_utc",
        "history_feature_status",
        "history_permission_granted",
        "total_records",
    ):
        if key in manifest:
            res.f(
                "export_metadata",
                key,
                manifest[key],
                surface="companion",
                artifact=Path(p).name,
                vendor="health-connect",
                conf=.95,
            )
    for metric, details in metrics.items():
        if not isinstance(details, dict):
            continue
        csv_file = details.get("csv_file")
        count = details.get("count")
        if isinstance(csv_file, str) and isinstance(count, int) and not isinstance(count, bool):
            res.f(
                "export_metric_manifest",
                metric,
                json.dumps({"file": csv_file, "count": count}, sort_keys=True),
                surface="companion",
                artifact=Path(p).name,
                vendor="health-connect",
                conf=.95,
            )
    return True

class Analyzer:
    def __init__(self, case, hint="other", tz="UTC", progress=None, should_cancel=None):
        self.case, self.hint, self.tz = case, hint, tz; self.res = Result(); self.det = []; self.errors = []; self.toollog = []; self.progress = progress or (lambda m: None)
        self.should_cancel = should_cancel if should_cancel is not None else (lambda: False)

    def _check_cancel(self):
        if self.should_cancel():
            raise AnalysisCancelled("Analysis cancelled by caller")

    def D(self, p, kind, status, headline, why, cannot=(), nxt=(), conf=.8, n=0):
        self.det.append({"artifact": Path(p).name, "kind": kind, "status": status, "headline": headline, "why": list(why), "cannot_conclude": list(cannot), "next_steps": list(nxt), "confidence": conf, "samples": n})

    def _tool_error(self, p, name, error):
        self.res.f(
            "analysis_tool_error",
            name,
            f"{type(error).__name__}: {error}"[:500],
            artifact=Path(p).name,
            vendor=name,
            conf=.8,
        )

    def _file_tool_triage(self, p, info):
        if p.suffix.lower() in TRIAGE_EXCLUDED_SUFFIXES:
            return []

        if info.get("file_cmd"):
            self.res.f(
                "file_identification",
                "file",
                info["file_cmd"],
                artifact=p.name,
                vendor="file",
                conf=.9,
            )

        available = E.available()
        exiftool = available.get("exiftool")
        if exiftool:
            try:
                rc, out, err = E.run(
                    [
                        exiftool,
                        "-json",
                        "-n",
                        "-FileName",
                        "-FileSize",
                        "-FileType",
                        "-MIMEType",
                        "-Make",
                        "-Model",
                        "-CreateDate",
                        "-ModifyDate",
                        "-SerialNumber",
                        "-Software",
                        "-FirmwareVersion",
                        str(p),
                    ],
                    30,
                    self.toollog,
                    self.should_cancel,
                )
                if rc:
                    self._tool_error(p, "exiftool", err.strip() or f"exit code {rc}")
                else:
                    for metadata in json.loads(out or "[]")[:1]:
                        for key, value in metadata.items():
                            if key == "SourceFile" or value in (None, ""):
                                continue
                            rendered = json.dumps(value, ensure_ascii=True) if isinstance(value, (dict, list)) else str(value)
                            self.res.f(
                                "file_metadata",
                                key,
                                rendered[:500],
                                artifact=p.name,
                                vendor="exiftool",
                                conf=.9,
                            )
            except AnalysisCancelled:
                raise
            except (OSError, TimeoutError, json.JSONDecodeError) as error:
                self._tool_error(p, "exiftool", error)

        strings_tool = available.get("strings")
        if strings_tool:
            try:
                with tempfile.TemporaryDirectory(prefix="wearable-strings-") as work:
                    staged = Path(work) / "scan.bin"
                    with p.open("rb") as source, staged.open("wb") as target:
                        target.write(source.read(STRINGS_SCAN_BYTES))
                    rc, out, err = E.run(
                        [strings_tool, "-n", "8", str(staged)],
                        30,
                        self.toollog,
                        self.should_cancel,
                    )
                if rc:
                    self._tool_error(p, "strings", err.strip() or f"exit code {rc}")
                else:
                    relevant = re.compile(
                        r"heart|steps?|battery|activity|sleep|sqlite|fitbit|garmin|wear|"
                        r"firmware|version|serial|https?://|bluetooth|\bble\b",
                        re.IGNORECASE,
                    )
                    for index, line in enumerate(out.splitlines()):
                        if relevant.search(line):
                            self.res.f(
                                "string_lead",
                                f"external_string_{index}",
                                line.strip()[:240],
                                surface="firmware",
                                artifact=p.name,
                                vendor="strings",
                                conf=.4,
                            )
                            if index >= 100:
                                break
            except AnalysisCancelled:
                raise
            except (OSError, TimeoutError) as error:
                self._tool_error(p, "strings", error)

        hits = []
        if available.get("binwalk"):
            try:
                hits = E.binwalk_scan(p, self.toollog, self.should_cancel)
            except AnalysisCancelled:
                raise
            except (OSError, TimeoutError, RuntimeError) as error:
                self._tool_error(p, "binwalk", error)
            for offset, description in hits[:60]:
                self.res.f(
                    "binwalk_signature",
                    f"0x{offset:x}",
                    description[:120],
                    surface="firmware",
                    artifact=p.name,
                    vendor="binwalk",
                    conf=.6,
                )
        return hits

    def process(self, p, depth=0):
        p = Path(p)
        try:
            self._process(p, depth)
        except AnalysisCancelled:
            raise
        except EvidenceIntegrityError:
            raise
        except TimestampAmbiguousError as e:
            self.D(
                p,
                "timestamp",
                "TIMESTAMP_AMBIGUOUS",
                "Timestamp values have multiple plausible epoch interpretations",
                [str(e)],
                ["No observations using the ambiguous timestamps were accepted."],
                ["Identify the source format or provide its documented epoch, then re-analyse."],
                .95,
            )
        except Exception as e:
            diag = diagnose(e, p.name); self.errors.append(diag); self.case.log("error", artifact=p.name, rule=diag["rule"], technical=diag["technical"])
            self.D(p, "?", "ERROR", diag["title"], [diag["what_happened"], diag["likely_cause"]], [diag["what_it_means"]], diag["next_steps"], .0)

    def _ingest(self, mod, p):
        self._check_cancel()
        before = len(self.res.samples); r = mod.ingest(p, self.case, should_cancel=self.should_cancel); self._check_cancel(); self.res.extend(r); return len(self.res.samples) - before, r

    def _process(self, p, depth):
        self._check_cancel()
        self.case.add_evidence(p, "other"); info = E.sniff(p, should_cancel=self.should_cancel); self._check_cancel(); k = info["kind"]
        if p.suffix.lower() in (".pcap", ".pcapng") and k not in ("pcap", "pcapng"):
            k = p.suffix.lower()[1:]
            info["detail"] = (info.get("detail", "") + "; " if info.get("detail") else "") + "capture extension supplied; tshark validates the contents"
        self.progress(f"{p.name}: identified as {k}" + (f" ({info['file_cmd']})" if info.get("file_cmd") else ""))
        basis = [f"type signature: {k}" + (f" ({info['detail']})" if info["detail"] else ""), f"entropy {info['entropy']} bits/byte; {info['high_entropy_share']:.0%} of blocks >7.5", f"size {info['size']} bytes"]
        hits = self._file_tool_triage(p, info)
        if k == "corrupt": return self.D(p, k, "CORRUPT", "Container structure is damaged or truncated", basis, ["Contents unavailable"], ["Re-acquire the file and compare hashes"], .85)
        if k == "empty": return self.D(p, k, "CORRUPT", "File is empty", basis, ["Nothing can be concluded"], ["Re-acquire the file"], .95)
        if k == "sqlite":
            n, _ = self._ingest(companion, p)
            if n: return self.D(p, k, "DATA_EXTRACTED", f"SQLite database decoded: {n} human-related samples", basis, n=n)
            inv = E.sqlite_inventory(p)
            return self.D(p, k, "PROPRIETARY_UNDECODED", "Valid SQLite database, but no recognisable heart-rate/step tables", basis + [f"tables: {', '.join(f'{t} ({c} rows)' for t, c in inv[:15])}"],
                          ["Cannot say whether tables hold health data in an unknown schema"], ["Provide the app/version so a schema mapping can be added"], .8)
        if k == "realm":
            av = E.available()
            _, r = self._ingest(hardware, p)
            return self.D(
                p,
                k,
                "PROPRIETARY_UNDECODED",
                "Realm database candidate identified; records were not decoded",
                basis
                + [
                    "Realm is not a SQLite database; no SQLite schema was assumed.",
                    f"binwalk signatures: {len(hits)}"
                    if av["binwalk"]
                    else "binwalk is not installed; structural scanning was skipped.",
                ]
                + r.notes,
                [
                    "The Realm schema and records are not available to this parser; no conclusion about their contents is made."
                ],
                [
                    "Identify the app and version that created the Realm file.",
                    "Export or decode it with a compatible Realm SDK and re-analyse the resulting structured data.",
                ],
                .9,
            )
        if k in ("fit", "gpx", "tcx"):
            n, r = self._ingest(storage, p)
            if n: return self.D(p, k, "DATA_EXTRACTED", f"{k.upper()} decoded: {n} samples", basis, n=n)
            if k == "fit":
                return self.D(
                    p,
                    k,
                    "PROPRIETARY_UNDECODED",
                    "FIT activity file identified, but no FIT decoder is installed",
                    basis + r.notes,
                    ["The file contents were not decoded; no conclusion about its human data can be made."],
                    ["Decode with a validated FIT parser and re-analyse the resulting records."],
                    .9,
                )
            return self.D(p, k, "NO_HUMAN_DATA", f"{k.upper()} parsed but had no heart-rate or location samples", basis + r.notes, ["No activity is inferred"], [], .7)
        if k == "xlsx":
            n, r = self._ingest(storage, p)
            if n:
                return self.D(
                    p,
                    k,
                    "DATA_EXTRACTED",
                    f"XLSX health/activity spreadsheet decoded: {n} samples",
                    basis + r.notes + r.truncation_notes,
                    n=n,
                )
            return self.D(
                p,
                k,
                "PROPRIETARY_UNDECODED",
                "XLSX spreadsheet parsed without supported health-metric columns",
                basis + r.notes + r.truncation_notes,
                ["Unmapped worksheet columns were not interpreted."],
                ["Provide documented column meanings or an explicitly supported export."],
                .7,
            )
        if k == "apple_xml" or (k == "json" and re.match(r"(heart_rate|steps)-", p.name)):
            n, r = self._ingest(companion, p)
            if n:
                return self.D(p, k, "DATA_EXTRACTED", f"{n} samples decoded", basis + r.notes, n=n)
            return self.D(
                p,
                k,
                "PROPRIETARY_UNDECODED",
                "Recognised export format, but no supported metric mapping was found",
                basis + r.notes,
                ["The export may contain health records that this parser does not yet map."],
                ["Identify the record types or add a validated format mapping."],
                .7,
            )
        if k in ("csv", "tsv"):
            b = len(self.res.samples)
            try:
                parsed = parse_csv(
                    p,
                    self.res,
                    delimiter="\t" if k == "tsv" else ",",
                    vendor=k,
                )
            except MixedSubjectsError as e:
                return self.D(
                    p,
                    k,
                    "MIXED_SUBJECTS",
                    f"{k.upper()} contains multiple subject identifiers; records were not combined",
                    basis + [str(e)],
                    ["No single-person activity or behaviour can be concluded from this mixed file."],
                    ["Split the file by subject identifier and analyse each subject separately."],
                    .95,
                )
            self._check_cancel()
            if parsed and len(self.res.samples) > b:
                return self.D(
                    p,
                    k,
                    "DATA_EXTRACTED",
                    f"{k.upper()} columns mapped heuristically: {len(self.res.samples) - b} samples",
                    basis,
                    ["Column meaning was inferred from header names"],
                    conf=.6,
                    n=len(self.res.samples) - b,
                )
            return self.D(
                p,
                k,
                "PROPRIETARY_UNDECODED",
                f"{k.upper()} without recognisable time + heart-rate/step columns",
                basis,
                ["Meaning of the columns is unknown"],
                ["Provide a column dictionary"],
                .7,
            )
        if k == "hw_ble_log":
            _, r = self._ingest(hw_ble_log, p)
            event_count = sum(
                finding[0] == "bluetooth_bond_state_change"
                for finding in r.findings
            )
            if event_count:
                return self.D(
                    p,
                    k,
                    "METADATA_EXTRACTED",
                    f"{event_count} Bluetooth bond-state transition(s) extracted",
                    basis + r.notes + r.truncation_notes,
                    [
                        "Bond-state transitions are device/pairing metadata, not health measurements.",
                        "No device name or address was inferred from the log.",
                    ],
                )
            return self.D(
                p,
                k,
                "PROPRIETARY_UNDECODED",
                "Bluetooth log identified, but no complete bond-state transition pairs were decoded",
                basis + r.notes + r.truncation_notes,
                ["No health measurements were inferred from log lines."],
                ["Provide a log with paired previous-state and bond-state entries."],
                .7,
            )
        if k == "json":
            manifest_result = Result()
            if parse_health_connect_manifest(p, manifest_result):
                self.res.extend(manifest_result)
                return self.D(
                    p,
                    k,
                    "METADATA_EXTRACTED",
                    "Health Connect export manifest decoded",
                    basis
                    + [
                        "Export metadata and per-metric record counts were retained for comparison with the archive contents."
                    ],
                    [
                        "The manifest contains export metadata, not timestamped observations."
                    ],
                    [],
                    .95,
                )
            d = json.loads(p.read_text(errors="ignore")); keys = list(d[0].keys())[:12] if isinstance(d, list) and d and isinstance(d[0], dict) else list(d.keys())[:12] if isinstance(d, dict) else []
            return self.D(p, k, "PROPRIETARY_UNDECODED", "JSON with an unrecognised schema", basis + [f"top-level keys: {keys}"], ["Cannot map fields to human metrics without a schema"], ["Provide vendor/app + version"], .7)
        if k == "har":
            d = json.loads(p.read_text(errors="ignore")); hosts = sorted({re.sub(r"^https?://([^/]+).*", r"\1", e["request"]["url"]) for e in d["log"]["entries"]})
            for h in hosts[:50]: self.res.f("network_host", h, "contacted in HAR capture", surface="network", artifact=p.name, conf=.9)
            return self.D(p, k, "NO_HUMAN_DATA", f"HAR capture lists {len(hosts)} hosts; response bodies are not decoded", basis + [f"hosts: {hosts[:8]}"], ["Health payloads in bodies are not interpreted"], ["Export bodies as JSON and upload them"], .6)
        if k in ("btsnoop", "pcap", "pcapng"):
            analyzer = (
                "bluetooth"
                if k == "btsnoop"
                else capture_analyzer(p, should_cancel=self.should_cancel)
            )
            if analyzer == "network":
                _, r = self._ingest(network, p)
                tls_observed = any(
                    finding[0] == "network_application_status"
                    and finding[1] == "TLS application data"
                    for finding in r.findings
                )
                tls_handshake_observed = any(
                    finding[0] == "network_application_status"
                    and finding[1] == "TLS handshake"
                    for finding in r.findings
                )
                if not any(finding[0].startswith("network_") for finding in r.findings):
                    return self.D(
                        p,
                        k,
                        "UNSUPPORTED",
                        "Unsupported network capture protocol or format",
                        basis + r.notes + r.truncation_notes,
                        ["No supported IP network metadata was decoded."],
                        ["Verify the capture format and link-layer protocol."],
                        .8,
                    )
                return self.D(
                    p,
                    k,
                    "APPLICATION_PAYLOAD_ENCRYPTED" if tls_observed else "NETWORK_METADATA_EXTRACTED",
                    "Network metadata extracted; captured TLS application data is encrypted and not interpreted"
                    if tls_observed
                    else "Network metadata extracted; TLS handshake metadata is visible and no application-data records were observed"
                    if tls_handshake_observed
                    else "Network metadata extracted; application data was not decoded",
                    basis
                    + [f"{len(r.findings)} network findings recorded"]
                    + r.notes
                    + r.truncation_notes,
                    [
                        "Network endpoints and visible protocol metadata do not reveal encrypted request or response bodies.",
                        "Exported payload files are raw per-packet chunks, not reassembled or decoded application messages.",
                    ],
                    [
                        "Provide authorized TLS session keys or a documented application schema for further analysis."
                    ],
                    .9,
                )
            if analyzer == "unsupported":
                return self.D(
                    p,
                    k,
                    "UNSUPPORTED",
                    "Unsupported capture protocol or format",
                    basis,
                    ["The capture's link-layer protocol is not supported."],
                    ["Provide a capture using a supported Bluetooth or IP network protocol."],
                    .8,
                )
            n, r = self._ingest(bluetooth, p)
            leads = [f for f in r.findings if f[0].startswith("lead_")]
            network_findings = [
                finding for finding in r.findings
                if finding[0].startswith("network_")
            ]
            if n:
                return self.D(
                    p,
                    k,
                    "DATA_EXTRACTED",
                    f"Bluetooth capture decoded: {n} heart-rate/battery samples",
                    basis
                    + [f"{len(leads)} vendor-specific handles left undecoded"]
                    + r.notes
                    + r.truncation_notes,
                    ["Vendor-specific payloads are not interpreted."],
                    n=n,
                )
            if network_findings:
                return self.D(
                    p,
                    k,
                    "PROPRIETARY_UNDECODED",
                    "Capture metadata decoded; no standard BLE health measurements were found",
                    basis
                    + [f"{len(network_findings)} network metadata findings recorded"]
                    + r.notes
                    + r.truncation_notes,
                    [
                        "Network metadata does not establish that health data was present or absent.",
                        "Raw packet payload bytes were extracted; application objects and meanings were not decoded.",
                    ],
                    [
                        "Identify the app/device protocol and provide its documented schema for a validated decoder."
                    ],
                    .8,
                )
            if r.notes:
                raise ValueError(r.notes[-1])
            return self.D(
                p,
                k,
                "NO_HUMAN_DATA",
                "Capture decoded; no standard BLE health traffic found",
                basis,
                ["Over-the-air encrypted traffic would look the same; absence is not proof."],
                [],
                .6,
            )
        if k == "archive":
            if info["locked"]: return self.D(p, k, "ENCRYPTED_OR_LOCKED", "Archive is password-protected", basis + ["encryption flag set on entries"], ["Contents unknown; no password guessing is performed"], ["Obtain the password through lawful process"], .95)
            if depth >= MAX_DEPTH: return self.D(p, k, "UNSUPPORTED", "Nested archive depth limit reached", basis, ["Inner content not analysed"], [], .9)
            if E.available().get("7z"):
                try:
                    listing = E.sevenzip_list(p, self.toollog, self.should_cancel)
                    if "Encrypted = +" in listing:
                        return self.D(
                            p,
                            k,
                            "ENCRYPTED_OR_LOCKED",
                            "Archive contains encrypted entries",
                            basis + ["7-Zip reports encrypted archive entries."],
                            ["Contents unknown; no password guessing is performed."],
                            ["Obtain the password through lawful process."],
                            .95,
                        )
                    entries = [
                        line[7:].strip()
                        for line in listing.splitlines()
                        if line.startswith("Path = ") and line[7:].strip() != str(p)
                    ]
                    self.res.f(
                        "archive_inventory",
                        "7z_entries",
                        f"{len(entries)} member path(s) listed",
                        artifact=p.name,
                        vendor="7z",
                        conf=.9,
                    )
                    for entry in entries[:100]:
                        self.res.f(
                            "archive_member",
                            entry[:240],
                            "Listed by 7-Zip",
                            artifact=p.name,
                            vendor="7z",
                            conf=.9,
                        )
                except AnalysisCancelled:
                    raise
                except (OSError, TimeoutError, RuntimeError) as error:
                    self._tool_error(p, "7z", error)
            dest = self.case.root / "derived" / f"{p.name}_x{depth}"
            try: files = E.safe_extract(p, dest)
            except ValueError as e:
                if "no native extractor" not in str(e): raise
                files = E.sevenzip_extract(p, dest, self.toollog, self.should_cancel)
            self.D(p, k, "CONTAINER", f"Archive unpacked: {len(files)} files", basis)
            sample_start = len(self.res.samples)
            finding_start = len(self.res.findings)
            for f in files: self.case.add_evidence(f, "other", derived_from=p.name); self.process(f, depth + 1)
            self._reconcile_export_manifest(
                files,
                self.res.samples[sample_start:],
                self.res.findings[finding_start:],
            )
            return
        if k in ("opaque", "binary", "text", "unknown"):
            return self._binary(p, info, basis, depth, hits)
        return self.D(p, k, "UNSUPPORTED", "Unrecognised format", basis, ["Nothing can be concluded"], [], .6)

    def _reconcile_export_manifest(self, members, samples, findings):
        """Compare a recognized manifest's per-file counts with decoded archive records."""
        member_names = {Path(member).name.casefold() for member in members}
        metric_names = {"sleep_sessions": "sleep_duration"}
        manifests = {
            row[4]
            for row in findings
            if row[0] == "export_metric_manifest"
        }
        for manifest_name in manifests:
            for category, metric, value, surface, artifact, vendor, confidence in findings:
                if category != "export_metric_manifest" or artifact != manifest_name:
                    continue
                details = json.loads(value)
                filename = details["file"]
                if Path(filename).name.casefold() not in member_names:
                    actual = None
                    status = "source file not present in this archive"
                else:
                    target_metric = metric_names.get(metric, metric)
                    actual = sum(
                        sample["artifact"].casefold() == Path(filename).name.casefold()
                        and sample["metric"] == target_metric
                        for sample in samples
                    )
                    status = "match" if actual == details["count"] else "count differs"
                decoded_text = "not available" if actual is None else str(actual)
                self.res.f(
                    "manifest_reconciliation",
                    metric,
                    f"{filename}: manifest {details['count']}; decoded {decoded_text} ({status})",
                    surface="companion",
                    artifact=manifest_name,
                    vendor="health-connect",
                    conf=.95,
                )

    def _binary(self, p, info, basis, depth, hits):
        av = E.available()
        n, r = self._ingest(hardware, p)                                  # entropy, strings, filesystem signatures, FIT/SQLite carving
        children = 0
        if hits and depth < MAX_DEPTH:
            dest = self.case.root / "derived" / f"{p.name}_bw{depth}"
            try:
                fs = E.binwalk_extract(p, dest, self.toollog, self.should_cancel)
            except AnalysisCancelled:
                raise
            except (OSError, TimeoutError, RuntimeError) as error:
                self._tool_error(p, "binwalk", error)
                fs = []
            for f in fs[:200]:
                self.case.add_evidence(f, "firmware", derived_from=p.name)
                self.process(f, depth + 1)
                children += 1
        if av.get("unblob") and depth < MAX_DEPTH:
            if info["size"] > UNBLOB_MAX_INPUT_BYTES:
                self.res.f(
                    "analysis_tool_skipped",
                    "unblob",
                    f"Input exceeds the {UNBLOB_MAX_INPUT_BYTES // (1 << 20)} MiB analysis limit.",
                    artifact=p.name,
                    vendor="unblob",
                    conf=.9,
                )
            else:
                dest = self.case.root / "derived" / f"{p.name}_ub{depth}"
                try:
                    files = E.unblob_extract(p, dest, self.toollog, self.should_cancel)
                except AnalysisCancelled:
                    raise
                except (OSError, TimeoutError, RuntimeError, ValueError) as error:
                    self._tool_error(p, "unblob", error)
                    files = []
                for f in files[:200]:
                    self.case.add_evidence(f, "firmware", derived_from=p.name)
                    self.process(f, depth + 1)
                    children += 1
                if len(files) > 200:
                    self.res.truncation_notes.append(
                        f"unblob extracted more than 200 files from {p.name}; later files were not analysed."
                    )
        if n:
            return self.D(
                p,
                info["kind"],
                "DATA_EXTRACTED",
                f"Carved structured files from the image: {n} samples",
                basis + [f"binwalk hits: {len(hits)}", f"{children} extracted files analysed"],
                ["Fragmented/wear-levelled data may be missing"],
                n=n,
                conf=.7,
            )
        fw = [f for f in r.findings if f[0] in ("architecture", "string_version_string", "string_url", "signature")]
        if info["kind"] == "opaque" and not hits and not fw:
            return self.D(p, "opaque", "ENCRYPTED_OR_LOCKED", "Opaque high-entropy data: consistent with encryption or compression", basis + ["no known signatures found", f"binwalk: {'no hits' if av['binwalk'] else 'not installed'}"],
                          ["Cannot distinguish encryption from compression", "No user data is claimed to exist inside"], ["Obtain keys/credentials lawfully", "Identify the producing app or chip"], .75)
        if fw or hits:
            return self.D(p, info["kind"], "NO_HUMAN_DATA", "Firmware/system image: describes the device, contains no recoverable user data", basis + [f"{len(hits)} binwalk signatures", f"{children} extracted files analysed"] + [f"{f[0]}: {f[1]}" for f in fw[:4]],
                          ["User health data, if any, would be in a different partition/area not recovered here"], ["Dump the user-data partition"], .7)
        return self.D(p, info["kind"], "UNSUPPORTED", "Unrecognised content; nothing could be decoded", basis, ["No conclusion about human data is possible"], ["Identify the source device/app"], .6)

    def run(self, files):
        try:
            for f in files:
                self._check_cancel()
                self.process(f)
            self._check_cancel()
            return self.finish()
        except AnalysisCancelled:
            self.case.log("analysis_cancelled", processed_determinations=len(self.det))
            raise

    def finish(self):
        S, F = self.res.frames(); removed = 0; dup = 0
        duplicate_by_metric = {}
        implausible_by_metric = {}
        implausible_reasons = {}
        if len(S):
            duplicate_mask = S.duplicated(
                ["ts", "metric", "value", "device", "participant_id"],
                keep="first",
            )
            if duplicate_mask.any():
                duplicate_by_metric = (
                    S.loc[duplicate_mask]
                    .groupby("metric")
                    .size()
                    .astype(int)
                    .to_dict()
                )
            n0 = len(S)
            S = S.drop_duplicates(
                ["ts", "metric", "value", "device", "participant_id"]
            ).reset_index(drop=True)
            dup = n0 - len(S)   # same file reached via several unpack routes
        if len(S):                                              # physiological plausibility gate (prevents garbage becoming 'behaviour')
            bad = (
                ((S.metric == "heart_rate") & ((S.value < PLAUSIBILITY_LIMITS["heart_rate"][0]) | (S.value > PLAUSIBILITY_LIMITS["heart_rate"][1])))
                | ((S.metric == "steps") & ((S.value < PLAUSIBILITY_LIMITS["steps"][0]) | (S.value > PLAUSIBILITY_LIMITS["steps"][1])))
                | ((S.metric == "steps_daily") & ((S.value < PLAUSIBILITY_LIMITS["steps_daily"][0]) | (S.value > PLAUSIBILITY_LIMITS["steps_daily"][1])))
                | ((S.metric == "spo2") & ((S.value < PLAUSIBILITY_LIMITS["spo2"][0]) | (S.value > PLAUSIBILITY_LIMITS["spo2"][1])))
                | ((S.metric == "sleep_duration") & ((S.value <= PLAUSIBILITY_LIMITS["sleep_duration"][0]) | (S.value > PLAUSIBILITY_LIMITS["sleep_duration"][1])))
            )
            if bad.any():
                implausible_by_metric = (
                    S.loc[bad]
                    .groupby("metric")
                    .size()
                    .astype(int)
                    .to_dict()
                )
                implausible_reasons = {
                    "heart_rate": "outside 25–230 bpm",
                    "steps": "outside 0–1000 steps per interval",
                    "steps_daily": "outside 0–100000 steps/day",
                    "spo2": "outside 0–100%",
                    "sleep_duration": "outside >0–24 hours",
                }
            removed = int(bad.sum()); S = S[~bad].reset_index(drop=True)
        prof = build_profile(S, F, self.tz); statuses = {d["status"] for d in self.det}
        if prof["claims"] and prof["metrics"]:
            o = build_report_headline(S, prof)
        elif len(S):
            o = build_report_headline(S, prof)
        else:
            if "APPLICATION_PAYLOAD_ENCRYPTED" in statuses:
                o = {
                    "status": "APPLICATION_PAYLOAD_ENCRYPTED",
                    "headline": "Network metadata extracted; application payload is encrypted",
                    "detail": "Captured TLS application data and packet payload chunks do not expose encrypted application messages. No health data was decoded.",
                }
            elif "NETWORK_METADATA_EXTRACTED" in statuses or "APPLICATION_DATA_DECODED" in statuses:
                o = {
                    "status": "NETWORK_METADATA_EXTRACTED",
                    "headline": "Network metadata extracted; no health metrics decoded",
                    "detail": "Endpoints and visible protocol metadata describe network activity only. No health data was inferred.",
                }
            else:
                top = next((s for s in PRECEDENCE if s in statuses), "UNSUPPORTED")
                why = [f"{d['artifact']}: {d['headline']}" for d in self.det if d["status"] == top][:5]
                o = {"status": "NO_HUMAN_METRICS", "headline": f"No human-related metrics could be produced - {STATUS[top].lower()}", "detail": "No activity or behaviour has been inferred. " + " | ".join(why)}
        outcome = {"overall": o, "determinations": self.det, "errors": self.errors, "tools": E.available(), "toollog": self.toollog,
                   "sanity": {
                       "implausible_samples_removed": removed,
                       "duplicate_samples_removed": dup,
                       "duplicate_by_metric": duplicate_by_metric,
                       "implausible_by_metric": implausible_by_metric,
                       "implausible_reasons": implausible_reasons,
                   }, "notes": self.res.notes}
        if self.res.truncation_notes:
            outcome["truncation_notes"] = list(self.res.truncation_notes)
        return outcome, S, F, prof
