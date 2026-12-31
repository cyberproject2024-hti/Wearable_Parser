"""Evidence ingestion adapters.

Adapters decode only formats for which this module has an explicit mapping.
Unknown schemas are recorded as findings/notes rather than guessed.
Each public adapter exposes ingest(path, case) -> schema.Result.
"""
from __future__ import annotations
from collections import deque
import hashlib, json, re, sqlite3, struct
from pathlib import Path
import xml.etree.ElementTree as ET
import pandas as pd
from .schema import Result, epoch_to_utc
from . import tools
from .timeutil import TimestampAmbiguousError

SQLITE_MAX_ROWS = 1_000_000
XLSX_MAX_ROWS = 1_000_000
XLSX_MAX_SHEETS = 100
TSHARK_MAX_EXTRACTED_PAYLOADS = 100
TSHARK_MAX_EXTRACTED_BYTES = 16 << 20
HW_BLE_LOG_MAX_EVENTS = 500_000

_HW_BLE_PREVIOUS_STATE = re.compile(
    r"\bprevious[\s_-]+state\b[^\d]{0,16}(10|11|12)\b",
    re.IGNORECASE,
)
_HW_BLE_BOND_STATE = re.compile(
    r"\bbond[\s_-]+state\b[^\d]{0,16}(10|11|12)\b",
    re.IGNORECASE,
)
_HW_BLE_TIMESTAMP = re.compile(
    r"(?<!\d)(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)",
    re.IGNORECASE,
)
_ANDROID_BOND_STATES = {10: "none", 11: "bonding", 12: "bonded"}


def capture_analyzer(path, should_cancel=None):
    """Classify a capture from its packet protocols, never from its filename."""
    tshark = tools.resolve_tool("tshark")
    if not tshark:
        raise FileNotFoundError(
            "tshark is not installed; install Wireshark or place tshark in the application's tools folder."
        )
    command = [
        tshark,
        "-n",
        "-r",
        str(path),
        "-c",
        "100",
        "-T",
        "fields",
        "-e",
        "frame.protocols",
    ]
    process = tools.run_command(command, 120, should_cancel=should_cancel)
    if process.returncode:
        raise RuntimeError(process.stderr.strip()[:500] or "tshark returned non-zero")
    protocols = {
        token.lower()
        for line in (process.stdout or "").splitlines()
        for token in line.split(":")
    }
    if any(token.startswith(("bluetooth", "btle", "bthci", "btatt", "btl2cap", "btsdp", "btsnoop")) for token in protocols):
        return "bluetooth"
    if any(token.startswith(("eth", "ip", "ipv6", "arp", "tcp", "udp", "wlan", "wifi", "sll")) for token in protocols):
        return "network"
    if protocols:
        return "unsupported"
    raise RuntimeError("tshark found no supported Bluetooth or IP network protocols in the capture")


def _case_context(case, p):
    return {"artifact": Path(p).name, "surface": "other", "vendor": "unknown"}


def _add_df(r, df, p, surface, vendor="unknown"):
    """Map conservative timestamp/metric column aliases from a tabular export."""
    if df is None or df.empty: return 0
    cols = {str(c).lower().strip(): c for c in df.columns}
    time_col = next((cols[x] for x in ("timestamp", "time", "datetime", "date", "starttime", "start_time", "activityminute") if x in cols), None)
    if time_col is None: return 0
    subject_col = next(
        (
            cols[name]
            for name in (
                "id",
                "user",
                "user_id",
                "userid",
                "participant",
                "participant_id",
                "subject",
                "subject_id",
                "person_id",
            )
            if name in cols
        ),
        None,
    )
    participant_ids = (
        df[subject_col].astype("string").str.strip()
        if subject_col
        else None
    )
    ts = epoch_to_utc(df[time_col])
    aliases = {"heart_rate": ("heartrate", "heart_rate", "hr", "bpm", "heartratebpm"),
               "steps": ("steps", "stepcount", "step_count", "minuteSteps".lower()),
               "battery": ("battery", "batterylevel", "battery_level", "batterypercent"),
               "spo2": ("spo2", "oxygen", "oxygen_saturation")}
    count = 0
    for metric, names in aliases.items():
        c = next((cols[n] for n in names if n in cols), None)
        if c is None: continue
        vals = pd.to_numeric(df[c], errors="coerce")
        before = len(r.samples)
        r.bulk(
            ts,
            metric,
            vals,
            surface=surface,
            artifact=Path(p).name,
            vendor=vendor,
            conf=.65,
            participant_ids=participant_ids,
        )
        count += len(r.samples) - before
    return count


def _fitbit_takeout(r, obj, p):
    """Normalize documented Fitbit Takeout heart-rate and step record shapes."""
    match = re.match(r"(heart_rate|steps)-", p.name, re.I)
    if not match:
        return 0
    metric = match.group(1).lower()
    rows = obj if isinstance(obj, list) else (
        obj.get("data", obj.get("records", [])) if isinstance(obj, dict) else []
    )
    if not isinstance(rows, list):
        return 0
    count = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        timestamp = row.get("dateTime", row.get("timestamp", row.get("time")))
        value = row.get("value")
        if isinstance(value, dict):
            value = value.get("bpm") if metric == "heart_rate" else value.get("steps", value.get("value"))
        before = len(r.samples)
        r.s(
            timestamp,
            "heart_rate" if metric == "heart_rate" else "steps",
            value,
            surface="companion",
            artifact=p.name,
            vendor="fitbit-takeout",
            conf=.8,
        )
        count += len(r.samples) - before
    return count


def _apple_health_xml(r, p):
    """Stream Apple Health records whose measurements are stored as XML attributes."""
    events = ET.iterparse(p, events=("start", "end"))
    _, root = next(events)
    if root.tag.split("}")[-1] != "HealthData":
        return False
    metric_types = {
        "HKQuantityTypeIdentifierHeartRate": "heart_rate",
        "HKQuantityTypeIdentifierStepCount": "steps",
    }
    mapped = 0
    for event, node in events:
        if event != "end":
            continue
        if node.tag.split("}")[-1] == "Record":
            metric = metric_types.get(node.attrib.get("type"))
            if metric:
                before = len(r.samples)
                r.s(
                    node.attrib.get("startDate"),
                    metric,
                    node.attrib.get("value"),
                    device=node.attrib.get("sourceName", "Apple Health"),
                    surface="companion",
                    artifact=p.name,
                    vendor="apple-health",
                    conf=.9,
                )
                mapped += len(r.samples) - before
            node.clear()
            root.clear()
    if not mapped:
        r.notes.append("Apple Health export parsed, but no supported heart-rate or step records were found.")
    return True


class companion:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        p = Path(path); r = Result(); ctx = _case_context(case, p)
        if p.suffix.lower() in (".json", ".xml"):
            try:
                if p.suffix.lower() == ".json":
                    obj = json.loads(p.read_text(encoding="utf-8-sig")); rows = obj if isinstance(obj, list) else obj.get("data", obj.get("records", [])) if isinstance(obj, dict) else []
                    if not _fitbit_takeout(r, obj, p) and isinstance(rows, list):
                        _add_df(r, pd.DataFrame(rows), p, "companion")
                else:
                    if not _apple_health_xml(r, p):
                        root = ET.parse(p).getroot(); rows=[]
                        for node in root.iter():
                            if list(node):
                                row={c.tag.split("}")[-1]: c.text for c in node}
                                if row: rows.append(row)
                        _add_df(r, pd.DataFrame(rows), p, "companion")
            except TimestampAmbiguousError:
                raise
            except Exception as e: r.notes.append(f"Companion export could not be parsed: {type(e).__name__}: {e}")
            if not r.samples: r.notes.append("Structured companion export recognised, but no supported timestamp + metric mapping was found.")
            return r
        # SQLite: inventory first, then only select tables/columns with clear metric semantics.
        uri = f"{p.resolve().as_uri()}?mode=ro"
        try:
            con = sqlite3.connect(uri, uri=True)
            tables = con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            for (table,) in tables:
                safe = table.replace('"', '""')
                df = pd.read_sql_query(
                    f'SELECT * FROM "{safe}" LIMIT {SQLITE_MAX_ROWS + 1}', con
                )
                if len(df) > SQLITE_MAX_ROWS:
                    r.truncation_notes.append(
                        f"SQLite table {table!r} exceeded the {SQLITE_MAX_ROWS:,}-row analysis "
                        "limit; later rows were not analysed."
                    )
                    df = df.head(SQLITE_MAX_ROWS)
                n = _add_df(r, df, p, "companion")
                if n: r.f("database_table", table, f"{n} mapped metric observations", surface="companion", artifact=p.name, conf=.8)
            con.close()
            if not r.samples: r.notes.append("SQLite database opened read-only; no table exposed a recognised timestamp and health-metric column mapping.")
        except sqlite3.Error as e: r.notes.append(f"SQLite database could not be read: {e}")
        return r


class hw_ble_log:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        p = Path(path)
        result = Result()
        pending_previous_states = deque()
        unmatched_bond_states = 0
        local_timestamps = False
        event_count = 0
        truncated = False

        with p.open("r", encoding="utf-8", errors="replace") as source:
            for line_number, line in enumerate(source, start=1):
                if (
                    line_number == 1 or line_number % 1000 == 0
                ) and should_cancel and should_cancel():
                    raise tools.AnalysisCancelled("Analysis cancelled by caller")

                previous_match = _HW_BLE_PREVIOUS_STATE.search(line)
                timestamp_match = _HW_BLE_TIMESTAMP.search(line)
                timestamp = timestamp_match.group(1) if timestamp_match else None
                if timestamp_match and not re.search(
                    r"(?:Z|[+-]\d{2}:?\d{2})$",
                    timestamp,
                    re.IGNORECASE,
                ):
                    local_timestamps = True
                if previous_match:
                    pending_previous_states.append(
                        (int(previous_match.group(1)), line_number, timestamp)
                    )

                bond_match = _HW_BLE_BOND_STATE.search(line)
                if not bond_match:
                    continue
                if (
                    not pending_previous_states
                    or pending_previous_states[0][1] >= line_number
                ):
                    unmatched_bond_states += 1
                    continue

                previous_state, previous_line, previous_timestamp = (
                    pending_previous_states.popleft()
                )
                new_state = int(bond_match.group(1))
                event_timestamp = timestamp or previous_timestamp
                timestamp_timezone = (
                    "explicit in timestamp"
                    if event_timestamp
                    and re.search(
                        r"(?:Z|[+-]\d{2}:?\d{2})$",
                        event_timestamp,
                        re.IGNORECASE,
                    )
                    else "device-local; timezone/offset not recorded"
                    if event_timestamp
                    else "not recorded"
                )
                result.f(
                    "bluetooth_bond_state_change",
                    event_timestamp or "Not recorded",
                    (
                        "event_type=bond_state_change; "
                        f"previous_state={previous_state} "
                        f"({_ANDROID_BOND_STATES[previous_state]}); "
                        f"new_state={new_state} ({_ANDROID_BOND_STATES[new_state]}); "
                        f"timezone={timestamp_timezone}; "
                        f"source_lines={previous_line},{line_number}"
                    ),
                    surface="companion",
                    artifact=p.name,
                    vendor="android-hwblelog",
                    conf=.9,
                )
                event_count += 1
                if event_count >= HW_BLE_LOG_MAX_EVENTS:
                    truncated = True
                    break

        if pending_previous_states:
            result.notes.append(
                f"{len(pending_previous_states)} previous-state line(s) had no following bond-state line."
            )
        if unmatched_bond_states:
            result.notes.append(
                f"{unmatched_bond_states} bond-state line(s) had no preceding previous-state line."
            )
        if local_timestamps:
            result.notes.append(
                "HwBleLog timestamps were preserved verbatim; timestamps without an explicit offset "
                "are treated as device-local and no timezone was inferred."
            )
        if truncated:
            result.truncation_notes.append(
                f"HwBleLog reached the {HW_BLE_LOG_MAX_EVENTS:,}-event analysis limit; later lines, if any, were not analysed."
            )
        if not event_count:
            result.notes.append(
                "No complete Android bond-state transition pairs were decoded."
            )
        return result


class storage:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        p=Path(path); r=Result(); ext=p.suffix.lower()
        if ext == ".xlsx":
            try:
                workbook = pd.ExcelFile(p, engine="openpyxl")
                try:
                    sheet_names = workbook.sheet_names
                    if len(sheet_names) > XLSX_MAX_SHEETS:
                        r.truncation_notes.append(
                            f"Workbook exceeded the {XLSX_MAX_SHEETS}-sheet analysis "
                            "limit; later sheets were not analysed."
                        )
                    for sheet_name in sheet_names[:XLSX_MAX_SHEETS]:
                        if should_cancel and should_cancel():
                            raise tools.AnalysisCancelled("Analysis cancelled by caller")
                        df = pd.read_excel(
                            workbook,
                            sheet_name=sheet_name,
                            nrows=XLSX_MAX_ROWS + 1,
                        )
                        if len(df) > XLSX_MAX_ROWS:
                            r.truncation_notes.append(
                                f"Worksheet {sheet_name!r} exceeded the "
                                f"{XLSX_MAX_ROWS:,}-row analysis limit; later rows "
                                "were not analysed."
                            )
                            df = df.head(XLSX_MAX_ROWS)
                        _add_df(r, df, p, "storage", vendor=f"xlsx:{sheet_name}")
                finally:
                    workbook.close()
            except tools.AnalysisCancelled:
                raise
            except Exception as e:
                r.notes.append(
                    f"XLSX spreadsheet could not be parsed: {type(e).__name__}: {e}"
                )
            if not r.samples and not r.notes:
                r.notes.append(
                    "XLSX spreadsheet parsed, but no supported timestamp and health-metric "
                    "columns were found."
                )
            return r
        try:
            if ext == ".fit":
                # FIT binary decoding is deliberately delegated; no guessed byte offsets.
                r.notes.append("FIT file identified, but no FIT decoder is bundled. Install a validated FIT parser to decode records.")
                return r
            root=ET.parse(p).getroot()
            for node in root.iter():
                tag=node.tag.split("}")[-1].lower()
                if tag in ("trackpoint", "trkpt", "record"):
                    attrs={c.tag.split("}")[-1].lower(): c.text for c in node}
                    t=attrs.get("time") or attrs.get("timestamp")
                    if not t and "time" in node.attrib: t=node.attrib["time"]
                    if not t: continue
                    for sample in node.iter():
                        key = sample.tag.split("}")[-1].lower()
                        if key == "hr":
                            r.s(t, "heart_rate", sample.text, surface="storage", artifact=p.name, vendor="gpx-tcx", conf=.8)
                        elif key == "heartratebpm":
                            value = next(
                                (child.text for child in sample if child.tag.split("}")[-1].lower() == "value"),
                                sample.text,
                            )
                            r.s(t, "heart_rate", value, surface="storage", artifact=p.name, vendor="gpx-tcx", conf=.8)
                        elif key == "cadence" and sample.text:
                            r.s(t, "cadence", sample.text, surface="storage", artifact=p.name, vendor="gpx-tcx", conf=.8)
                    if "latitudedegrees" in attrs and "longitudedegrees" in attrs:
                        r.f("location_point", t, f"{attrs['latitudedegrees']},{attrs['longitudedegrees']}", surface="storage", artifact=p.name, vendor="tcx", conf=.9)
                    if "lat" in node.attrib and "lon" in node.attrib:
                        r.f("location_point", t, f"{node.attrib['lat']},{node.attrib['lon']}", surface="storage", artifact=p.name, vendor="gpx", conf=.9)
            if not r.samples and not r.findings: r.notes.append("XML activity file parsed, but no supported timestamped heart-rate, cadence or location records were found.")
        except Exception as e: r.notes.append(f"Activity file could not be parsed: {type(e).__name__}: {e}")
        return r


class bluetooth:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        p=Path(path); r=Result()
        # Decode standard BLE measurements and separately retain bounded raw packet payloads.
        tshark = tools.resolve_tool("tshark")
        if not tshark:
            raise FileNotFoundError(
                "tshark is not installed; install Wireshark or place tshark in the application's tools folder."
            )
        fields = (
            "frame.time_epoch",
            "frame.protocols",
            "frame.len",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.srcport",
            "tcp.dstport",
            "udp.srcport",
            "udp.dstport",
            "dns.qry.name",
            "tls.handshake.extensions_server_name",
            "btatt.handle",
            "btatt.value",
            "btatt.uuid16",
            "btatt.uuid128",
        )
        cmd = [
            tshark,
            "-n",
            "-r",
            str(p),
            "-c",
            "100000",
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "occurrence=f",
        ]
        cmd.extend(option for field in fields for option in ("-e", field))
        protocol_counts = {}
        endpoint_counts = {}
        dns_names = {}
        tls_names = {}
        ble_leads = set()
        packet_count = 0
        frame_length_count = 0
        try:
            proc = tools.run_command(cmd, 120, should_cancel=should_cancel)
            if proc.returncode: raise RuntimeError(proc.stderr.strip()[:500] or "tshark returned non-zero")
            for line in proc.stdout.splitlines():
                row = line.split("\t")
                if len(row) < len(fields):
                    row.extend([""] * (len(fields) - len(row)))
                (
                    timestamp,
                    protocols,
                    frame_length,
                    ipv4_src,
                    ipv4_dst,
                    ipv6_src,
                    ipv6_dst,
                    tcp_src_port,
                    tcp_dst_port,
                    udp_src_port,
                    udp_dst_port,
                    dns_name,
                    tls_name,
                    handle,
                    payload,
                    uuid16,
                    uuid128,
                ) = row[:len(fields)]
                packet_count += 1
                frame_length_count += bool(frame_length)
                protocol = protocols.split(":")[-1] if protocols else "unknown"
                protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1

                source = ipv4_src or ipv6_src
                destination = ipv4_dst or ipv6_dst
                source_port = tcp_src_port or udp_src_port
                destination_port = tcp_dst_port or udp_dst_port
                if source and destination:
                    endpoint = (
                        f"{source}:{source_port or '?'} -> "
                        f"{destination}:{destination_port or '?'}"
                    )
                    endpoint_counts[endpoint] = endpoint_counts.get(endpoint, 0) + 1
                if dns_name:
                    dns_names[dns_name] = dns_names.get(dns_name, 0) + 1
                if tls_name:
                    tls_names[tls_name] = tls_names.get(tls_name, 0) + 1

                characteristic_uuid = uuid16 or uuid128
                if not payload or not characteristic_uuid:
                    continue
                try:
                    characteristic = characteristic_uuid.lower().replace(":", "")
                    raw = bytes.fromhex(payload.replace(":", "").replace(" ", ""))
                    epoch = float(timestamp)
                    if characteristic.endswith("2a19") and raw:
                        r.s(
                            epoch,
                            "battery",
                            raw[0],
                            surface="network",
                            artifact=p.name,
                            vendor="ble-gatt",
                            conf=.9,
                        )
                    elif characteristic.endswith("2a37") and len(raw) >= 2:
                        heart_rate = int.from_bytes(raw[1:3], "little") if raw[0] & 1 else raw[1]
                        r.s(
                            epoch,
                            "heart_rate",
                            heart_rate,
                            surface="network",
                            artifact=p.name,
                            vendor="ble-gatt",
                            conf=.9,
                        )
                    else:
                        ble_leads.add((handle or "unknown", characteristic, len(raw)))
                except (ValueError, TypeError, OverflowError):
                    continue

            if packet_count:
                r.f(
                    "network_capture",
                    "packets",
                    f"{packet_count} packet(s) inspected; frame length available for "
                    f"{frame_length_count}",
                    surface="network",
                    artifact=p.name,
                    vendor="tshark",
                    conf=.95,
                )
                for protocol, count in sorted(protocol_counts.items()):
                    r.f("network_protocol", protocol, f"{count} packet(s)", surface="network", artifact=p.name, vendor="tshark", conf=.95)
                for endpoint, count in sorted(endpoint_counts.items())[:100]:
                    r.f("network_endpoint", endpoint, f"{count} packet(s)", surface="network", artifact=p.name, vendor="tshark", conf=.9)
                for name, count in sorted(dns_names.items())[:100]:
                    r.f("network_dns_name", name, f"{count} query packet(s)", surface="network", artifact=p.name, vendor="tshark", conf=.95)
                for name, count in sorted(tls_names.items())[:100]:
                    r.f("network_tls_server_name", name, f"{count} handshake(s)", surface="network", artifact=p.name, vendor="tshark", conf=.95)
                for handle, uuid, payload_size in sorted(ble_leads)[:100]:
                    r.f("lead_ble_handle", handle, f"UUID={uuid}; payload length={payload_size}", surface="network", artifact=p.name, vendor="ble-gatt", conf=.8)
                if packet_count >= 100000:
                    r.truncation_notes.append(
                        "Capture reached the 100,000-packet tshark analysis limit; later packets were not analysed."
                    )
            elif not r.samples:
                r.notes.append("Capture was opened by tshark, but no packet records were returned.")
            if not r.samples and packet_count:
                r.notes.append("Capture metadata was decoded, but no supported standard BLE health characteristic was identified.")
            if packet_count:
                _extract_capture_payloads(p, case, r, should_cancel)
        except tools.AnalysisCancelled:
            raise
        except Exception as e: r.notes.append(f"Bluetooth capture decoding failed: {type(e).__name__}: {e}")
        return r


class network:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        p = Path(path)
        r = Result()
        tshark = tools.resolve_tool("tshark")
        if not tshark:
            raise FileNotFoundError(
                "tshark is not installed; install Wireshark or place tshark in the application's tools folder."
            )
        fields = (
            "frame.number",
            "frame.time_epoch",
            "frame.len",
            "frame.protocols",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.srcport",
            "tcp.dstport",
            "udp.srcport",
            "udp.dstport",
            "dns.qry.name",
            "dns.flags.response",
            "dns.a",
            "dns.aaaa",
            "tls.handshake.extensions_server_name",
            "tls.handshake.version",
            "tls.record.version",
            "tls.handshake.ciphersuite",
            "tls.record.content_type",
        )
        command = [
            tshark,
            "-n",
            "-r",
            str(p),
            "-c",
            "100000",
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "occurrence=f",
        ]
        command.extend(option for field in fields for option in ("-e", field))
        process = tools.run_command(command, 120, should_cancel=should_cancel)
        if process.returncode:
            raise RuntimeError(process.stderr.strip()[:500] or "tshark returned non-zero")

        flows = {}
        dns_queries = set()
        dns_answers = set()
        tls_names = set()
        tls_details = set()
        tls_seen = False
        tls_application_data_seen = False
        packet_count = 0
        for line in (process.stdout or "").splitlines():
            row = line.split("\t")
            row.extend([""] * (len(fields) - len(row)))
            (
                packet_number,
                timestamp,
                frame_length,
                protocols,
                ipv4_source,
                ipv4_destination,
                ipv6_source,
                ipv6_destination,
                tcp_source_port,
                tcp_destination_port,
                udp_source_port,
                udp_destination_port,
                dns_name,
                dns_response,
                dns_ipv4_answer,
                dns_ipv6_answer,
                tls_name,
                tls_handshake_version,
                tls_record_version,
                tls_cipher,
                tls_content_type,
            ) = row[:len(fields)]
            source = ipv4_source or ipv6_source
            destination = ipv4_destination or ipv6_destination
            tcp = bool(tcp_source_port or tcp_destination_port)
            source_port = tcp_source_port or udp_source_port
            destination_port = tcp_destination_port or udp_destination_port
            protocol_set = set(protocols.lower().split(":"))
            transport = (
                "TCP" if tcp
                else "UDP" if source_port or destination_port
                else next(
                    (
                        protocol.upper()
                        for protocol in ("icmp", "icmpv6", "sctp", "gre", "esp")
                        if protocol in protocol_set
                    ),
                    "IP",
                )
            )
            if source and destination:
                packet_count += 1
                source_endpoint = (
                    f"{source}:{source_port}" if source_port else source
                )
                destination_endpoint = (
                    f"{destination}:{destination_port}"
                    if destination_port
                    else destination
                )
                key = (transport, *sorted((source_endpoint, destination_endpoint)))
                try:
                    epoch = float(timestamp)
                except (ValueError, TypeError):
                    epoch = None
                try:
                    byte_count = int(frame_length)
                except (ValueError, TypeError):
                    byte_count = 0
                flow = flows.setdefault(
                    key,
                    {
                        "protocol": transport,
                        "source": source_endpoint,
                        "destination": destination_endpoint,
                        "packet_count": 0,
                        "byte_count": 0,
                        "start_epoch": epoch,
                        "end_epoch": epoch,
                        "packet_numbers": [],
                    },
                )
                flow["packet_count"] += 1
                flow["byte_count"] += byte_count
                if epoch is not None:
                    flow["start_epoch"] = (
                        epoch if flow["start_epoch"] is None
                        else min(flow["start_epoch"], epoch)
                    )
                    flow["end_epoch"] = (
                        epoch if flow["end_epoch"] is None
                        else max(flow["end_epoch"], epoch)
                    )
                if packet_number and len(flow["packet_numbers"]) < 1000:
                    flow["packet_numbers"].append(packet_number)

            if dns_name and dns_response != "1":
                dns_queries.add((packet_number, dns_name))
            for answer in (dns_ipv4_answer, dns_ipv6_answer):
                if answer:
                    dns_answers.add((packet_number, answer))

            if (
                tls_name or tls_handshake_version or tls_record_version or tls_cipher
                or "tls" in protocol_set or "ssl" in protocol_set
            ):
                tls_seen = True
            if re.search(r"\b23\b", tls_content_type):
                tls_application_data_seen = True
            if tls_name:
                tls_names.add((packet_number, tls_name))
            for label, value in (
                ("handshake_version", tls_handshake_version),
                ("record_version", tls_record_version),
                ("cipher_suite", tls_cipher),
            ):
                if value:
                    tls_details.add((packet_number, label, value))

        artifact = p.name
        for flow in list(flows.values())[:1000]:
            r.f(
                "network_flow",
                f"{flow['source']} <-> {flow['destination']}",
                json.dumps(flow, sort_keys=True),
                surface="network",
                artifact=artifact,
                vendor="tshark",
                conf=.95,
            )
        for packet_number, name in sorted(dns_queries)[:1000]:
            r.f(
                "network_dns_query",
                packet_number or name,
                name,
                surface="network",
                artifact=artifact,
                vendor="tshark",
                conf=.95,
            )
        for packet_number, answer in sorted(dns_answers)[:1000]:
            r.f(
                "network_dns_answer",
                packet_number or answer,
                answer,
                surface="network",
                artifact=artifact,
                vendor="tshark",
                conf=.95,
            )
        for packet_number, name in sorted(tls_names)[:1000]:
            r.f(
                "network_tls_server_name",
                packet_number or name,
                name,
                surface="network",
                artifact=artifact,
                vendor="tshark",
                conf=.95,
            )
        for packet_number, label, value in sorted(tls_details)[:1000]:
            r.f(
                "network_tls_handshake",
                f"{packet_number}:{label}",
                value,
                surface="network",
                artifact=artifact,
                vendor="tshark",
                conf=.9,
            )
        if packet_count:
            r.f(
                "network_capture",
                "packets",
                f"{packet_count} IP packet(s) inspected",
                surface="network",
                artifact=artifact,
                vendor="tshark",
                conf=.95,
            )
            if tls_application_data_seen:
                r.f(
                    "network_application_status",
                    "TLS application data",
                    "Captured TLS application data is encrypted and not interpreted; only visible handshake metadata is reported.",
                    surface="network",
                    artifact=artifact,
                    vendor="tshark",
                    conf=.95,
                )
            elif tls_seen:
                r.f(
                    "network_application_status",
                    "TLS handshake",
                    "TLS handshake metadata is visible; no TLS application-data records were observed.",
                    surface="network",
                    artifact=artifact,
                    vendor="tshark",
                    conf=.95,
                )
            _extract_capture_payloads(p, case, r, should_cancel)
        else:
            r.notes.append("Capture was opened by tshark, but no IP packet records were returned.")
        return r


def _extract_capture_payloads(path, case, result, should_cancel):
    tshark = tools.resolve_tool("tshark")
    if not tshark:
        return
    fields = (
        "frame.number",
        "ip.src",
        "ipv6.src",
        "tcp.srcport",
        "udp.srcport",
        "ip.dst",
        "ipv6.dst",
        "tcp.dstport",
        "udp.dstport",
        "tcp.payload",
        "udp.payload",
        "data.data",
        "btatt.value",
    )
    command = [
        tshark,
        "-n",
        "-r",
        str(path),
        "-Y",
        "frame.len <= 65535 && (tcp.payload || udp.payload || data.data || btatt.value)",
        "-c",
        str(TSHARK_MAX_EXTRACTED_PAYLOADS),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    command.extend(option for field in fields for option in ("-e", field))
    process = tools.run_command(command, 120, should_cancel=should_cancel)
    if process.returncode:
        raise RuntimeError(process.stderr.strip()[:500] or "tshark payload extraction returned non-zero")

    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(path).stem)[:80] or "capture"
    output_dir = Path(case.root) / "derived" / f"{stem}_tshark_payloads"
    extracted_bytes = 0
    extracted_count = 0
    payload_limit_hit = False
    rows = (process.stdout or "").splitlines()
    for row_index, line in enumerate(rows):
        row = line.split("\t")
        row.extend([""] * (len(fields) - len(row)))
        (
            packet_number,
            ipv4_source,
            ipv6_source,
            tcp_source_port,
            udp_source_port,
            ipv4_destination,
            ipv6_destination,
            tcp_destination_port,
            udp_destination_port,
            tcp_payload,
            udp_payload,
            data_payload,
            ble_payload,
        ) = row[:len(fields)]
        payload_field = next(
            (
                (transport, value)
                for transport, value in (
                    ("tcp", tcp_payload),
                    ("udp", udp_payload),
                    ("data", data_payload),
                    ("btatt", ble_payload),
                )
                if value
            ),
            None,
        )
        if payload_field is None:
            continue
        transport, encoded_payload = payload_field
        try:
            payload = bytes.fromhex(encoded_payload.replace(":", "").replace(" ", ""))
        except ValueError:
            result.f(
                "network_payload_error",
                packet_number or str(row_index + 1),
                "TShark returned a payload value that was not valid hexadecimal.",
                surface="network",
                artifact=Path(path).name,
                vendor="tshark",
                conf=.9,
            )
            continue
        if not payload:
            continue
        if extracted_count >= TSHARK_MAX_EXTRACTED_PAYLOADS or (
            extracted_bytes + len(payload) > TSHARK_MAX_EXTRACTED_BYTES
        ):
            payload_limit_hit = True
            result.truncation_notes.append(
                f"Payload export stopped at {extracted_count} packet(s) or "
                f"{TSHARK_MAX_EXTRACTED_BYTES:,} bytes for {Path(path).name}."
            )
            break

        packet_id = re.sub(r"[^0-9]", "", packet_number) or str(row_index + 1)
        destination = ipv4_destination or ipv6_destination or "unknown"
        source = ipv4_source or ipv6_source or "unknown"
        source_port = tcp_source_port or udp_source_port or "?"
        destination_port = tcp_destination_port or udp_destination_port or "?"
        output_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(payload).hexdigest()
        payload_path = output_dir / (
            f"packet-{int(packet_id):06d}-{transport}-{digest[:12]}.bin"
        )
        payload_path.write_bytes(payload)
        case.add_evidence(payload_path, "network", derived_from=Path(path).name)
        result.f(
            "network_payload",
            packet_id,
            f"raw {transport} packet chunk: {len(payload)} bytes; not reassembled or decoded; "
            f"{source}:{source_port} -> {destination}:{destination_port}; "
            f"sha256={digest}; extracted={payload_path.name}",
            surface="network",
            artifact=Path(path).name,
            vendor="tshark",
            conf=.95,
        )
        extracted_count += 1
        extracted_bytes += len(payload)

    if len(rows) >= TSHARK_MAX_EXTRACTED_PAYLOADS and not payload_limit_hit:
        result.truncation_notes.append(
            f"Payload export reached the {TSHARK_MAX_EXTRACTED_PAYLOADS}-packet limit "
            f"for {Path(path).name}; later payloads were not analysed."
        )


class firmware:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        r=Result(); r.notes.append("Firmware ingestion is currently signature/inventory-oriented. No user-health records are claimed from firmware bytes.")
        return r


class hardware:
    @staticmethod
    def ingest(path, case, should_cancel=None):
        p=Path(path); r=Result()
        try:
            with p.open("rb") as source:
                data = source.read(64 * 1024 * 1024)
            # Extract printable strings only as leads; never treat them as decoded user metrics.
            strings=re.findall(rb"[\x20-\x7e]{8,}",data)
            for i,s in enumerate(strings[:500]):
                text=s.decode("ascii",errors="replace")[:240]
                if re.search(r"heart|step|battery|activity|sleep|sqlite|fitbit|garmin|wear",text,re.I):
                    r.f("string_lead",f"offset_candidate_{i}",text,surface="hardware",artifact=p.name,conf=.35)
            if not r.findings: r.notes.append("No relevant printable strings were found in the inspected prefix; this does not establish absence of data.")
        except Exception as e: r.notes.append(f"Hardware image inspection failed: {type(e).__name__}: {e}")
        return r
