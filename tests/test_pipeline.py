"""Baseline scenarios (synthetic evidence). Each asserts the CONCLUSION the system must reach, including refusals."""
import gzip, json, shutil, sqlite3, subprocess, tempfile, zipfile
from datetime import datetime, timedelta
from pathlib import Path
import shutil as file_shutil
import numpy as np, pytest
from smartwatch_fw import Case, Analyzer, build_report
from smartwatch_fw.demo_tools import prepare_fitbit_demo
from smartwatch_fw.explain import diagnose


def _make_gadgetbridge(path):
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE MI_BAND_ACTIVITY_SAMPLE "
        "(TIMESTAMP TEXT, HEART_RATE REAL, STEPS REAL)"
    )
    start = datetime(2026, 1, 1)
    rows = []
    for minute in range(5 * 24 * 60):
        timestamp = start + timedelta(minutes=minute)
        heart_rate = 58 if timestamp.hour < 7 or timestamp.hour >= 22 else 78
        steps = 15 if 8 <= timestamp.hour < 20 else 0
        rows.append((timestamp.isoformat(), heart_rate, steps))
    connection.executemany(
        "INSERT INTO MI_BAND_ACTIVITY_SAMPLE VALUES (?, ?, ?)", rows
    )
    connection.commit()
    connection.close()


def _make_btsnoop(path):
    path.write_bytes(b"btsnoop\x00" + b"\x00" * 24)


def _make_firmware(path):
    path.write_bytes(b"MZ" + b"synthetic firmware image; no user records")


def _make_dump(path, source):
    file_shutil.copyfile(source, path)


@pytest.fixture(scope="module")
def ev():
    d = Path(tempfile.mkdtemp()); _make_gadgetbridge(d / "gb"); _make_btsnoop(d / "btsnoop_hci.log"); _make_firmware(d / "fw.bin"); _make_dump(d / "spi.bin", d / "gb")
    (d / "random.bin").write_bytes(np.random.default_rng(1).integers(0, 256, 300000, dtype=np.uint8).tobytes())
    (d / "x.json").write_text('{"user":{"a":1}}'); (d / "empty.bin").write_bytes(b""); (d / "trunc.zip").write_bytes(b"PK\x03\x04" + b"\0" * 30)
    c = sqlite3.connect(d / "app.db"); c.execute("create table notes(id int)"); c.commit(); c.close()
    if shutil.which("7z"): subprocess.run(["7z", "a", "-pSECRET", str(d / "locked.zip"), str(d / "x.json")], capture_output=True)
    return d

def run(ev, *names):
    case = Case("T-" + "-".join(names)[:30], "t", "ref", tempfile.mkdtemp()); o, S, F, p = Analyzer(case, "other", "Asia/Kolkata").run([ev / n for n in names]); return case, o, S, F, p

@pytest.mark.parametrize("names,status", [(("gb", "btsnoop_hci.log"), "HUMAN_METRICS_AVAILABLE"), (("spi.bin",), "HUMAN_METRICS_AVAILABLE"), (("fw.bin",), "NO_HUMAN_METRICS"),
    (("random.bin",), "NO_HUMAN_METRICS"), (("app.db",), "NO_HUMAN_METRICS"), (("x.json",), "NO_HUMAN_METRICS"), (("empty.bin",), "NO_HUMAN_METRICS"), (("trunc.zip",), "NO_HUMAN_METRICS")])
def test_overall_status(ev, names, status): assert run(ev, *names)[1]["overall"]["status"] == status

def test_refusals_are_explicit(ev):
    for n, st in (("random.bin", "ENCRYPTED_OR_LOCKED"), ("app.db", "PROPRIETARY_UNDECODED"), ("x.json", "PROPRIETARY_UNDECODED"), ("trunc.zip", "CORRUPT")):
        case, o, S, F, p = run(ev, n); assert o["determinations"][0]["status"] == st and S.empty and not p["claims"] and "No activity or behaviour has been inferred" in o["overall"]["detail"]

@pytest.mark.skipif(not shutil.which("7z"), reason="7z missing")
def test_locked_archive_not_attacked(ev): d = run(ev, "locked.zip")[1]["determinations"][0]; assert d["status"] == "ENCRYPTED_OR_LOCKED" and "no password guessing" in " ".join(d["cannot_conclude"]).lower()

def test_profile_values_and_no_double_counting(ev):
    p = run(ev, "gb", "spi.bin")[4]; assert 45 <= p["metrics"]["resting_hr"] <= 60 and 5000 < p["metrics"]["avg_daily_steps"] < 20000 and "rest_onset" not in p["metrics"]

@pytest.mark.skipif(not shutil.which("binwalk"), reason="binwalk missing")
def test_binwalk_extraction_recurses(ev):
    (ev / "wrapped.bin").write_bytes(b"VENDORHDR" + b"\0" * 200 + gzip.compress((ev / "gb").read_bytes()) + b"\0" * 64)
    case, o, S, F, p = run(ev, "wrapped.bin"); assert o["overall"]["status"] == "HUMAN_METRICS_AVAILABLE" and any(t["tool"] == "binwalk" for t in o["toollog"])

def test_zip_bomb_and_traversal_guards(ev):
    from smartwatch_fw import engines as E
    z = ev / "evil.zip"
    with zipfile.ZipFile(z, "w") as f: f.writestr("../../escape.txt", "x"); f.writestr("ok.txt", "y")
    out = E.safe_extract(z, ev / "ex"); assert [p.name for p in out] == ["ok.txt"] and not (ev.parent / "escape.txt").exists()

def test_report_and_custody(ev):
    case, o, S, F, p = run(ev, "gb"); h = build_report(case, S, F, p, o, "UTC", {"family": "x", "interface": "cloud"}); assert "Conclusion" in h and case.verify()
    custody_path = case.root / "custody.jsonl"
    lines = custody_path.read_text().splitlines()
    event = json.loads(lines[0])
    event["action"] = "tampered"
    lines[0] = json.dumps(event)
    custody_path.write_text("\n".join(lines) + "\n")
    assert not case.verify()

def test_store_round_trips_unicode_report(tmp_path, monkeypatch):
    from smartwatch_fw import store
    monkeypatch.setattr(store, "CASES", tmp_path / "cases")
    csv_path = tmp_path / "heart_rate.csv"
    csv_path.write_text(
        "start_time,value_1\n2024-01-01 08:00:00,73\n",
        encoding="utf-8",
    )
    case = Case("T-unicode-report", "t", "ref", tmp_path / "cases")
    outcome, samples, findings, _ = Analyzer(case, "cloud", "UTC").run([csv_path])
    html = "<p>Timeline → results</p>"

    store.save(case, samples, findings, outcome, {"files": [csv_path.name]}, html)

    assert store.load(case.id)[-1] == html

def test_explainer_covers_common_failures():
    assert diagnose(sqlite3.DatabaseError("file is not a database"))["rule"] == "db_unreadable" and diagnose(TimeoutError("x"))["rule"] == "tool_timeout"
    assert diagnose(RuntimeError("boom"))["rule"] == "unclassified" and diagnose(MemoryError())["safe_to_retry"]


@pytest.mark.parametrize(
    ("name", "signature", "kind"),
    [
        ("capture.pcap", b"\xd4\xc3\xb2\xa1", "pcap"),
        ("capture.pcapng", b"\x0a\x0d\x0d\x0a", "pcapng"),
    ],
)
def test_tshark_capture_metadata_and_ble_measurements(
    name, signature, kind, tmp_path, monkeypatch
):
    capture = tmp_path / name
    capture.write_bytes(signature + b"\x00" * 24)
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda tool: "mock-tshark" if tool == "tshark" else None,
    )
    fields = [
        "1767225600",
        "eth:ethertype:ip:tcp:tls",
        "74",
        "192.0.2.10",
        "198.51.100.20",
        "",
        "",
        "49152",
        "443",
        "",
        "",
        "",
        "api.example.test",
        "",
        "",
        "",
    ]
    ble_fields = [
        "1767225660",
        "btle:btatt",
        "40",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "0x0001",
        "00:4b",
        "0x2a37",
    ]
    output = "\t".join(fields) + "\n" + "\t".join(ble_fields) + "\n"

    def run_tshark(command, timeout, **kwargs):
        assert command[command.index("-r") + 1] == str(capture)
        if command[-1] == "frame.protocols":
            return subprocess.CompletedProcess(
                command,
                0,
                "eth:ethertype:ip:tcp:tls\nbtle:btatt\n",
                "",
            )
        if "-Y" in command:
            assert command[command.index("-c") + 1] == "100"
            payload = [
                "7",
                "192.0.2.10",
                "",
                "49152",
                "",
                "198.51.100.20",
                "",
                "443",
                "",
                "48656c6c6f",
                "",
                "",
                "",
            ]
            return subprocess.CompletedProcess(command, 0, "\t".join(payload) + "\n", "")
        assert "btatt.uuid16" in command
        assert "btatt.uuid128" in command
        assert "btatt.uuid" not in command
        assert command[command.index("-c") + 1] == "100000"
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tshark)
    case = Case(f"T-{kind}", "t", "ref", tmp_path / "cases")

    outcome, samples, findings, _ = Analyzer(case, "network", "UTC").run([capture])

    assert outcome["determinations"][0]["kind"] == kind
    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples[["metric", "value"]].to_dict("records") == [
        {"metric": "heart_rate", "value": 75.0}
    ]
    assert "api.example.test" in findings.loc[
        findings.category == "network_tls_server_name", "key"
    ].tolist()
    payload_finding = findings.loc[
        findings.category == "network_payload", "value"
    ].iloc[0]
    assert "5 bytes" in payload_finding
    assert "raw tcp packet chunk" in payload_finding
    assert "not reassembled or decoded" in payload_finding
    payload_files = list(
        (case.root / "derived" / "capture_tshark_payloads").glob(
            "packet-000007-tcp-*.bin"
        )
    )
    assert len(payload_files) == 1
    assert payload_files[0].read_bytes() == b"Hello"
    assert outcome["tools"]["tshark"] == "mock-tshark"


def test_pcapng_named_pcap_routes_to_network_analysis(tmp_path, monkeypatch):
    capture = tmp_path / "device_traffic.pcap"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda tool: "mock-tshark" if tool == "tshark" else None,
    )
    dns_query = [
        "10", "100", "70", "eth:ethertype:ip:udp:dns",
        "192.0.2.10", "192.0.2.53", "", "",
        "53000", "53", "", "", "api.example.test", "0", "", "",
        "", "", "", "",
    ]
    dns_response = [
        "11", "101", "88", "eth:ethertype:ip:udp:dns",
        "192.0.2.53", "192.0.2.10", "", "",
        "53", "53000", "", "", "api.example.test", "1",
        "198.51.100.10", "", "", "", "", "",
    ]
    ipv6_tls = [
        "12", "102", "120", "eth:ethertype:ipv6:tcp:tls",
        "", "", "2001:db8::1", "2001:db8::2",
        "50000", "443", "", "", "", "", "", "",
        "api.example.test", "0x0304", "0x0303", "0x1301", "23",
    ]

    def run_tshark(command, timeout, **kwargs):
        assert command[command.index("-r") + 1] == str(capture)
        if command[-1] == "frame.protocols":
            return subprocess.CompletedProcess(
                command, 0, "eth:ethertype:ip:udp:dns\neth:ethertype:ipv6:tcp:tls\n", ""
            )
        if "-Y" in command:
            return subprocess.CompletedProcess(command, 0, "", "")
        output = "\n".join(
            "\t".join(row) for row in (dns_query, dns_response, ipv6_tls)
        )
        return subprocess.CompletedProcess(command, 0, output + "\n", "")

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tshark)
    case = Case("T-network-capture", "t", "ref", tmp_path / "cases")

    outcome, samples, findings, _ = Analyzer(case, "network", "UTC").run([capture])

    assert outcome["determinations"][0]["kind"] == "pcapng"
    assert outcome["determinations"][0]["status"] == "APPLICATION_PAYLOAD_ENCRYPTED"
    assert outcome["overall"]["status"] == "APPLICATION_PAYLOAD_ENCRYPTED"
    assert samples.empty
    assert {"network_flow", "network_dns_query", "network_dns_answer",
            "network_tls_server_name", "network_tls_handshake"} <= set(findings.category)
    flow_values = findings.loc[findings.category == "network_flow", "value"].tolist()
    assert any('"packet_count": 2' in value and '"packet_numbers": ["10", "11"]' in value
               for value in flow_values)
    assert any("2001:db8::1:50000" in value for value in flow_values)
    assert findings.loc[
        findings.category == "network_tls_server_name", "value"
    ].tolist() == ["api.example.test"]
    assert not findings.category.str.contains("health|heart_rate", case=False).any()


def test_unrecognized_capture_link_type_is_not_reported_as_ble(tmp_path, monkeypatch):
    capture = tmp_path / "device_capture.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda tool: "mock-tshark" if tool == "tshark" else None,
    )

    def run_tshark(command, timeout, **kwargs):
        return subprocess.CompletedProcess(command, 0, "usb:data\n", "")

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tshark)
    case = Case("T-unsupported-capture", "t", "ref", tmp_path / "cases")

    outcome, samples, _, _ = Analyzer(case, "network", "UTC").run([capture])

    determination = outcome["determinations"][0]
    assert determination["status"] == "UNSUPPORTED"
    assert "Unsupported capture protocol" in determination["headline"]
    assert "BLE" not in determination["headline"]
    assert samples.empty


def test_tls_handshake_without_application_records_is_metadata_only(tmp_path, monkeypatch):
    capture = tmp_path / "handshake.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda tool: "mock-tshark" if tool == "tshark" else None,
    )
    handshake = [
        "1", "100", "80", "eth:ethertype:ipv6:tcp:tls",
        "", "", "2001:db8::1", "2001:db8::2",
        "50000", "443", "", "", "", "", "", "",
        "api.example.test", "0x0304", "0x0303", "0x1301", "22",
    ]

    def run_tshark(command, timeout, **kwargs):
        if command[-1] == "frame.protocols":
            return subprocess.CompletedProcess(command, 0, "eth:ethertype:ipv6:tcp:tls\n", "")
        if "-Y" in command:
            return subprocess.CompletedProcess(command, 0, "", "")
        return subprocess.CompletedProcess(
            command, 0, "\t".join(handshake) + "\n", ""
        )

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tshark)
    case = Case("T-tls-handshake", "t", "ref", tmp_path / "cases")

    outcome, samples, findings, _ = Analyzer(case, "network", "UTC").run([capture])

    assert outcome["determinations"][0]["status"] == "NETWORK_METADATA_EXTRACTED"
    assert outcome["overall"]["status"] == "NETWORK_METADATA_EXTRACTED"
    assert findings.loc[
        findings.category == "network_application_status", "value"
    ].str.contains("no TLS application-data records were observed").any()
    assert samples.empty


def test_boat_sync_pcapng_remains_bluetooth(tmp_path, monkeypatch):
    capture = tmp_path / "boat_sync.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 24)
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda tool: "mock-tshark" if tool == "tshark" else None,
    )
    ble_fields = [
        "1767225660", "btle:btatt", "40", "", "", "", "", "", "", "", "", "",
        "", "0x0001", "00:4b", "0x2a37",
    ]

    def run_tshark(command, timeout, **kwargs):
        if command[-1] == "frame.protocols":
            return subprocess.CompletedProcess(command, 0, "btle:btatt\n", "")
        if "-Y" in command:
            return subprocess.CompletedProcess(command, 0, "", "")
        return subprocess.CompletedProcess(
            command, 0, "\t".join(ble_fields) + "\n", ""
        )

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tshark)
    case = Case("T-boat-sync", "t", "ref", tmp_path / "cases")

    outcome, samples, _, _ = Analyzer(case, "network", "UTC").run([capture])

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples[["metric", "value"]].to_dict("records") == [
        {"metric": "heart_rate", "value": 75.0}
    ]


def test_unknown_binary_uses_available_reverse_engineering_tools(tmp_path, monkeypatch):
    evidence = tmp_path / "unknown.bin"
    evidence.write_bytes(b"\x00\x01\x02" + b"HeartRateService firmware version 1.2")
    tool_paths = {
        "file": "mock-file",
        "exiftool": "mock-exiftool",
        "strings": "mock-strings",
        "binwalk": "mock-binwalk",
        "unblob": "mock-unblob",
    }
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda name: tool_paths.get(name),
    )
    commands = []

    def run_tool(command, timeout, **kwargs):
        commands.append(command)
        if command[0] == "mock-file":
            output = "binary data"
        elif command[0] == "mock-exiftool":
            output = '[{"FileType":"BIN","FirmwareVersion":"1.2"}]'
        elif command[0] == "mock-strings":
            output = "HeartRateService\nfirmware version 1.2\n"
        elif command[0] == "mock-binwalk" and "-e" not in command:
            output = "32 0x20 embedded signature\n"
        else:
            output = ""
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tool)
    case = Case("T-re-tools", "t", "ref", tmp_path / "cases")

    outcome, _, findings, _ = Analyzer(case, "other", "UTC").run([evidence])

    assert {"mock-file", "mock-exiftool", "mock-strings", "mock-binwalk", "mock-unblob"} <= {
        command[0] for command in commands
    }
    assert {"file_metadata", "string_lead", "binwalk_signature"} <= set(findings.category)
    assert outcome["determinations"][0]["kind"] == "binary"


def test_pcap_extension_routes_to_tshark_even_without_a_known_signature(
    tmp_path, monkeypatch
):
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"not a capture")
    commands = []
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda name: "mock-tshark" if name == "tshark" else None,
    )

    def run_tshark(command, timeout, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_tshark)
    case = Case("T-invalid-pcap", "t", "ref", tmp_path / "cases")

    outcome, _, _, _ = Analyzer(case, "network", "UTC").run([capture])

    assert commands and commands[0][commands[0].index("-r") + 1] == str(capture)
    assert outcome["errors"]


def test_archives_are_inventoried_with_7zip_when_available(tmp_path, monkeypatch):
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("readme.txt", "contents")
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda name: "mock-7z" if name == "7z" else None,
    )
    commands = []

    def run_7zip(command, timeout, **kwargs):
        commands.append(command)
        listing = (
            f"Path = {archive}\nType = zip\n\n"
            "Path = readme.txt\nSize = 8\n"
        )
        return subprocess.CompletedProcess(command, 0, listing, "")

    monkeypatch.setattr("smartwatch_fw.tools.run_command", run_7zip)
    case = Case("T-7zip", "t", "ref", tmp_path / "cases")

    outcome, _, findings, _ = Analyzer(case, "other", "UTC").run([archive])

    assert commands and commands[0][1] == "l"
    assert "archive_member" in findings.category.tolist()
    assert outcome["determinations"][0]["status"] == "CONTAINER"


def test_realm_candidate_uses_safe_triage_without_claiming_decode(
    tmp_path, monkeypatch
):
    realm = tmp_path / "wearable.realm"
    realm.write_bytes(b"heart_rate step_count battery_level")
    monkeypatch.setattr(
        "smartwatch_fw.tools.resolve_tool",
        lambda tool: "mock-binwalk" if tool == "binwalk" else None,
    )
    monkeypatch.setattr(
        "smartwatch_fw.tools.run_command",
        lambda command, timeout, **kwargs: subprocess.CompletedProcess(
            command, 0, "32 0x20 Realm page signature\n", ""
        ),
    )
    case = Case("T-realm", "t", "ref", tmp_path / "cases")

    outcome, samples, findings, _ = Analyzer(case, "other", "UTC").run([realm])

    determination = outcome["determinations"][0]
    assert determination["kind"] == "realm"
    assert determination["status"] == "PROPRIETARY_UNDECODED"
    assert "Realm" in determination["headline"]
    assert samples.empty
    assert "binwalk_signature" in findings.category.tolist()
    assert "string_lead" in findings.category.tolist()


def test_missing_tshark_is_reported_as_missing_engine(tmp_path, monkeypatch):
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)
    monkeypatch.setattr("smartwatch_fw.tools.resolve_tool", lambda _tool: None)
    case = Case("T-no-tshark", "t", "ref", tmp_path / "cases")

    outcome, samples, _, _ = Analyzer(case, "network", "UTC").run([capture])

    assert samples.empty
    assert outcome["errors"][0]["rule"] == "tool_missing"


DEMO = Path(__file__).parents[1] / "demo_data"
@pytest.mark.skipif(not DEMO.exists(), reason="demo_data missing")
def test_real_fitbit_demo_and_pdf():
    from smartwatch_fw.report_pdf import build_pdf
    case = Case("T-demo", "t", "ref", tempfile.mkdtemp())
    participant_id, files, source_paths, excluded = prepare_fitbit_demo(
        DEMO, case.root / "intake" / "demo_single_participant"
    )
    o, S, F, p = Analyzer(case, "cloud", "UTC").run(files)
    assert participant_id
    assert source_paths and excluded
    assert len(S) > 0
    assert o["overall"]["status"] == "HUMAN_METRICS_AVAILABLE"
    assert "heart_rate" not in set(S.metric)
    assert "rest_onset" not in p["metrics"]                       # watch-off periods must NOT be reported as a rest pattern
    assert build_pdf(case, S, F, p, o, "UTC", {"family": "x", "interface": "cloud", "files": []})[:4] == b"%PDF"

def test_multi_person_csv_preserves_participant_ids_without_merging_records(tmp_path):
    f = tmp_path / "heartrate_all.csv"
    f.write_text(
        "Id,Time,Value\n"
        "1,4/12/2016 7:21:00 AM,70\n"
        "2,4/12/2016 7:21:00 AM,70\n"
    )
    case = Case("T-multi", "t", "ref", tempfile.mkdtemp())
    outcome, samples, _, _ = Analyzer(case, "cloud", "UTC").run([f])

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.participant_id.tolist() == ["1", "2"]
    assert samples.value.tolist() == [70.0, 70.0]

def test_heart_rate_value_1_is_recognized_from_filename(tmp_path):
    f = tmp_path / "heart_rate.csv"
    f.write_text(
        "start_time,end_time,value_1,start_utc,end_utc\n"
        "2024-01-01 08:00:00,2024-01-01 08:00:00,73,2024-01-01T02:30:00Z,2024-01-01T02:30:00Z\n"
    )
    case = Case("T-value-column", "t", "ref", tempfile.mkdtemp())
    outcome, samples, _, _ = Analyzer(case, "cloud", "UTC").run([f])

    assert outcome["determinations"][0]["status"] == "DATA_EXTRACTED"
    assert samples.metric.tolist() == ["heart_rate"]
    assert samples.value.tolist() == [73.0]
    assert samples.ts.iloc[0].isoformat() == "2024-01-01T02:30:00+00:00"


def test_health_connect_archive_combines_metrics_and_checks_manifest(tmp_path):
    archive = tmp_path / "health-connect.zip"
    manifest = {
        "schema_version": 2,
        "layer": "health_connect",
        "case_id": "test-export",
        "device_timezone": "Asia/Kolkata",
        "total_records": 7,
        "metrics": {
            "heart_rate": {"csv_file": "heart_rate.csv", "count": 2},
            "steps": {"csv_file": "steps.csv", "count": 2},
            "sleep_sessions": {"csv_file": "sleep_sessions.csv", "count": 1},
            "spo2": {"csv_file": "spo2.csv", "count": 2},
        },
    }
    files = {
        "heart_rate.csv": (
            "start_utc,end_utc,value_1\n"
            "2024-01-01T08:00:00Z,2024-01-01T08:00:00Z,72\n"
            "2024-01-01T08:01:00Z,2024-01-01T08:01:00Z,75\n"
        ),
        "steps.csv": (
            "start_utc,end_utc,value_1\n"
            "2024-01-01T08:00:00Z,2024-01-01T08:01:00Z,30\n"
            "2024-01-01T08:01:00Z,2024-01-01T08:02:00Z,45\n"
        ),
        "sleep_sessions.csv": (
            "start_time,end_time,value_1,start_utc,end_utc\n"
            "2024-01-01 22:00:00,2024-01-01 23:20:00,18,"
            "2024-01-01T22:00:00Z,2024-01-01T23:20:00Z\n"
        ),
        "spo2.csv": (
            "start_utc,end_utc,value_1\n"
            "2024-01-01T08:00:00Z,2024-01-01T08:00:00Z,97\n"
            "2024-01-01T08:01:00Z,2024-01-01T08:01:00Z,105\n"
        ),
    }
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("export/extraction_result.json", json.dumps(manifest))
        for name, contents in files.items():
            bundle.writestr(f"export/{name}", contents)

    case = Case("health-connect-archive", "test", "ingestion test", tmp_path / "cases")
    outcome, samples, findings, profile = Analyzer(
        case, "cloud", "Asia/Kolkata"
    ).run([archive])

    assert set(samples.metric) == {
        "heart_rate",
        "steps",
        "sleep_duration",
        "spo2",
    }
    assert samples.groupby("metric").size().to_dict() == {
        "heart_rate": 2,
        "sleep_duration": 1,
        "spo2": 1,
        "steps": 2,
    }
    assert outcome["sanity"]["implausible_samples_removed"] == 1
    assert profile["metrics"]["avg_spo2"] == 97
    assert profile["metrics"]["avg_recorded_daily_steps"] == 75
    assert profile["metrics"]["avg_recorded_sleep_session_hours"] == 1.33
    assert "full-day coverage is not established" in " ".join(
        claim["basis"] for claim in profile["claims"]
    )
    assert "uninterpreted source data" in " ".join(
        findings.loc[
            findings.category == "unmapped_source_field", "value"
        ].tolist()
    )
    assert findings.loc[
        findings.category == "manifest_reconciliation", "value"
    ].str.endswith("(match)").all()
    determinations = {
        item["artifact"]: item["status"] for item in outcome["determinations"]
    }
    assert determinations["extraction_result.json"] == "METADATA_EXTRACTED"
    assert all(determinations[name] == "DATA_EXTRACTED" for name in files)


def test_ambiguous_csv_epoch_has_explicit_verdict(tmp_path):
    f = tmp_path / "steps.csv"
    f.write_text("timestamp,steps\n1073001600,10\n1073001660,12\n")
    case = Case("T-ambiguous-time", "t", "ref", tempfile.mkdtemp())

    outcome, samples, _, _ = Analyzer(case, "cloud", "UTC").run([f])

    assert samples.empty
    assert outcome["determinations"][0]["status"] == "TIMESTAMP_AMBIGUOUS"
    assert not outcome["errors"]


@pytest.mark.parametrize("names", [("gb",), ("btsnoop_hci.log",), ("random.bin",), ("fw.bin",)])
def test_shared_report_model_never_crashes(ev, names):
    from smartwatch_fw.insights import build_insights, FIGS
    from smartwatch_fw.report_pdf import build_pdf
    case, o, S, F, p = run(ev, *names); R = build_insights(S, F, p, "Asia/Kolkata")
    assert all(k in R for k in ("kpis", "daily", "behaviour", "events", "identity", "state", "sessions"))
    for n in FIGS: R["fig"](n)
    assert build_pdf(case, S, F, p, o, "Asia/Kolkata", {"family": "x", "interface": "other", "files": list(names)}, R)[:4] == b"%PDF"

def test_activity_window_ignores_stray_night_steps():
    from smartwatch_fw.insights import build_insights
    import pandas as pd
    from smartwatch_fw.schema import Result
    r = Result()
    for day in range(1, 6):
        r.s(f"2026-01-0{day} 03:10:00", "steps", 3, surface="x", artifact="a")                         # stray steps at night
        for h in range(8, 20): r.s(f"2026-01-0{day} {h:02d}:00:00", "steps", 400, surface="x", artifact="a"); r.s(f"2026-01-0{day} {h:02d}:05:00", "heart_rate", 80, surface="x", artifact="a")
    S, F = r.frames(); from smartwatch_fw import build_profile
    R = build_insights(S, F, build_profile(S, F, "UTC"), "UTC"); w = R["behaviour"][R["behaviour"].Behaviour == "Typical active window"].Finding.iloc[0]
    assert w.startswith("08:00")
