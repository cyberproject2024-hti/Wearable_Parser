from __future__ import annotations

import json
import hashlib
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from desktop.pages.analysis_page import AddEvidenceDialog
from live_acquisition.audit import AcquisitionAuditLog
from live_acquisition.helper import HelperState, LiveHelperServer
from live_acquisition.models import (
    AcquisitionProfile,
    DeviceInfo,
    DevicePlatform,
    DeviceStatus,
)
from live_acquisition.policy import assess_device
from live_acquisition.service import validate_acquisition_profile


def _device(
    platform: DevicePlatform,
    os_version: str,
    **overrides,
) -> DeviceInfo:
    values = {
        "device_id": "mock-device",
        "platform": platform,
        "os_version": os_version,
    }
    values.update(overrides)
    return DeviceInfo(**values)


def test_core_acquisition_import_does_not_load_device_libraries():
    import live_acquisition

    assert live_acquisition is not None
    assert "live_acquisition.adapters.android" not in sys.modules
    assert "live_acquisition.adapters.ios" not in sys.modules
    assert not any(
        name in sys.modules
        for name in (
            "adbutils",
            "pymobiledevice3",
            "iphone_backup_decrypt",
            "paramiko",
            "garmin_fit_sdk",
        )
    )


def test_desktop_add_evidence_does_not_repeat_live_acquisition(qtbot):
    dialog = AddEvidenceDialog(
        case_metadata={
            "interface": "live",
            "live_acquisition_profile": AcquisitionProfile.NON_ROOTED_ANDROID.value,
        }
    )
    qtbot.addWidget(dialog)

    assert dialog.values()["live_data_acquisition"] is False
    assert dialog.live_profile.count() == 5
    assert dialog.live_profile.itemData(1) == AcquisitionProfile.ROOTED_ANDROID.value
    assert dialog.live_profile.itemData(2) == AcquisitionProfile.NON_ROOTED_ANDROID.value
    assert dialog.live_profile.itemData(3) == AcquisitionProfile.NON_JAILBROKEN_IPHONE.value
    assert dialog.live_profile.itemData(4) == AcquisitionProfile.JAILBROKEN_IPHONE.value
    assert dialog.live_profile.currentData() == AcquisitionProfile.NON_ROOTED_ANDROID.value
    assert not dialog.live_profile.isEnabled()
    assert dialog.live_connect_group.title() == "Device Connected"


def test_add_evidence_for_non_live_case_shows_no_connected_device(qtbot):
    dialog = AddEvidenceDialog(case_metadata={"interface": "device"})
    qtbot.addWidget(dialog)

    assert dialog.live_profile.currentText() == "None"
    assert dialog.values()["live_data_acquisition"] is False


def test_live_case_acquisition_registers_files_in_custody(qtbot, tmp_path, monkeypatch):
    from desktop.pages.case_management import CaseManagementPage
    from live_acquisition.models import AcquisitionResult
    from smartwatch_fw.casestore import CaseStore

    store = CaseStore(tmp_path / "cases")
    case = store.create_case("live-intake-case", "examiner", "authority")
    page = CaseManagementPage(store)
    qtbot.addWidget(page)
    evidence = case.root / "intake" / "LIVE_test-acquisition" / "acquired.csv"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("timestamp,steps\n2026-01-01T00:00:00Z,10\n", encoding="utf-8")
    digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
    from live_acquisition.manifest import build_manifest

    manifest, manifest_digest = build_manifest(
        acquisition_id="test-acquisition",
        acquisition_method="live_adb",
        package_path="intake/LIVE_test-acquisition",
        device={"model": "test"},
        selected_options={},
        files=[
            {
                "path": "acquired.csv",
                "source_path": "/sdcard/Download/acquired.csv",
                "acquisition_method": "user_export",
                "bytes": evidence.stat().st_size,
                "sha256_host": digest,
                "sha256_intake": digest,
            }
        ],
    )
    result = AcquisitionResult(
        DeviceStatus.READY,
        "Acquisition complete.",
        files=(evidence,),
        sha256={evidence.name: digest},
        details={
            "acquisition_id": "test-acquisition",
            "acquisition_manifest": manifest,
            "manifest_sha256": manifest_digest,
        },
    )
    monkeypatch.setattr(
        page, "_run_live_acquisition", lambda *_args: ([evidence], result)
    )
    next_steps = []
    monkeypatch.setattr(
        page,
        "_offer_live_acquisition_next_step",
        lambda case_id, files, message, download_directory=None: next_steps.append(
            (case_id, files, message, download_directory)
        ),
    )

    page.acquire_live_for_case(case.id, AcquisitionProfile.NON_ROOTED_ANDROID.value)

    registered = store.get_case(case.id).evidence
    assert any(item["sha256"] == result.sha256[evidence.name] for item in registered.values())
    assert store.verify(case.id)
    assert len(next_steps) == 1
    assert next_steps[0][:2] == (case.id, [evidence])
    assert "Profile: non_rooted_android" in next_steps[0][2]
    assert "Manifest SHA-256:" in next_steps[0][2]
    assert next_steps[0][3] is None


def test_live_acquisition_files_are_saved_to_case_and_selected_directory(
    qtbot, tmp_path
):
    from PySide6.QtWidgets import QProgressDialog
    from desktop.pages.case_management import CaseManagementPage
    from smartwatch_fw.casestore import CaseStore

    store = CaseStore(tmp_path / "cases")
    case = store.create_case("live-download-case", "examiner", "authority")
    page = CaseManagementPage(store)
    qtbot.addWidget(page)
    staging = tmp_path / "staging"
    source = staging / "ADB" / "SMS.txt"
    source.parent.mkdir(parents=True)
    source.write_text("authorized test fixture\n", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    from live_acquisition.manifest import build_manifest

    manifest, _ = build_manifest(
        acquisition_id="test-acquisition",
        acquisition_method="live_adb",
        package_path="intake/LIVE_test-acquisition",
        device={"model": "test"},
        selected_options={"include_device_context": True},
        files=[
            {
                "path": "ADB/SMS.txt",
                "source_path": "content query --uri content://sms",
                "acquisition_method": "adb_shell",
                "bytes": source.stat().st_size,
                "sha256_host": digest,
                "sha256_intake": digest,
            }
        ],
    )
    result = SimpleNamespace(
        details={
            "acquisition_id": "test-acquisition",
            "acquisition_manifest": manifest,
        }
    )
    audit = AcquisitionAuditLog(tmp_path / "acquisition-audit.jsonl")
    audit.record("DEVICE_COMMAND", command="content query", platform="android")
    selected_directory = tmp_path / "chosen-downloads"
    selected_directory.mkdir()
    status = QProgressDialog()
    qtbot.addWidget(status)

    copied, download_dir = page._save_live_acquisition_files(
        case,
        [source],
        staging,
        selected_directory,
        "test-acquisition",
        audit,
        0,
        result,
        status,
    )

    assert copied == [
        case.root / "intake" / "LIVE_test-acquisition" / "ADB" / "SMS.txt"
    ]
    exported = (
        selected_directory
        / "WearableParser_LiveEvidence_test-acquisition"
        / "ADB"
        / "SMS.txt"
    )
    assert download_dir == exported.parents[1]
    assert copied[0].read_bytes() == source.read_bytes()
    assert exported.read_bytes() == source.read_bytes()
    manifest_path = (
        case.root / "acquisitions" / "test-acquisition" / "manifest.json"
    )
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest_data["files"][0]["sha256_intake"] == digest
    assert manifest_data["acquisition_method"] == "live_adb"
    from live_acquisition.manifest import package_sha256

    assert manifest_data["package_sha256"] == package_sha256(
        manifest_data["files"]
    )
    assert any(
        event["action"] == "LIVE_ACQUISITION_AUDIT_LINK"
        and event["details"]["manifest_sha256"]
        for event in (
            json.loads(line)
            for line in (case.root / "custody.jsonl").read_text().splitlines()
        )
    )
    assert store.verify(case.id)


def test_live_acquisition_next_steps_choose_analysis_or_home(
    qtbot, tmp_path, monkeypatch
):
    from PySide6.QtWidgets import QMessageBox as QtMessageBox
    from desktop.pages import case_management
    from desktop.pages.case_management import CaseManagementPage
    from smartwatch_fw.casestore import CaseStore

    choice = {"label": "Yes"}

    class Prompt:
        ButtonRole = QtMessageBox.ButtonRole

        def __init__(self, _parent):
            self.buttons = {}
            self.selected = None

        def setWindowTitle(self, _title):
            pass

        def setText(self, _text):
            pass

        def setInformativeText(self, _text):
            pass

        def setDefaultButton(self, _button):
            pass

        def addButton(self, label, _role):
            button = object()
            self.buttons[label] = button
            return button

        def exec(self):
            self.selected = self.buttons[choice["label"]]

        def clickedButton(self):
            return self.selected

        @staticmethod
        def information(*_args, **_kwargs):
            pass

    store = CaseStore(tmp_path / "cases")
    case = store.create_case("live-next-step-case", "examiner", "authority")
    page = CaseManagementPage(store)
    qtbot.addWidget(page)
    home_requests = []
    page.home_requested.connect(lambda: home_requests.append(True))
    evidence = tmp_path / "acquired.csv"
    evidence.write_text("timestamp,steps\n2026-01-01T00:00:00Z,10\n", encoding="utf-8")
    monkeypatch.setattr(case_management, "QMessageBox", Prompt)

    page._offer_live_acquisition_next_step(
        case.id, [evidence], "Acquisition complete."
    )
    assert page.tabs.currentIndex() == 1

    choice["label"] = "No"
    page._offer_live_acquisition_next_step(
        case.id, [evidence], "Acquisition complete."
    )

    assert home_requests == [True]
    assert store.verify(case.id)


def test_desktop_and_web_engines_return_same_parsed_output(tmp_path):
    parser_script = """
import json
import sys
from pathlib import Path
from smartwatch_fw.casestore import CaseStore
from smartwatch_fw.service import run_analysis

case_root, input_path = Path(sys.argv[1]), Path(sys.argv[2])
store = CaseStore(case_root)
case = store.create_case("parity-case", "examiner", "authority")
case.add_evidence(input_path, surface="device")
run_analysis(case, [input_path], "Unknown / other wearable", "device", "UTC")
loaded_meta, samples, findings, _outcome, _html = store.load(case.id)
print(json.dumps({
    "status": loaded_meta["status"],
    "headline": loaded_meta["headline"],
    "samples": samples.to_dict(orient="records"),
    "findings": findings.to_dict(orient="records"),
}, default=str, sort_keys=True))
"""
    input_path = tmp_path / "same-input.csv"
    input_path.write_text(
        "timestamp,heart_rate,steps\n"
        "2026-01-01T10:00:00Z,70,100\n"
        "2026-01-01T10:01:00Z,72,200\n",
        encoding="utf-8",
    )
    application_root = Path(__file__).resolve().parents[1]
    repository_root = application_root.parent
    results = []

    for engine_root in (application_root, repository_root / "engine"):
        case_root = tmp_path / f"case-{engine_root.name}"
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                parser_script,
                str(case_root),
                str(input_path),
            ],
            cwd=engine_root,
            check=True,
            capture_output=True,
            text=True,
            env=os.environ.copy(),
        )
        results.append(json.loads(completed.stdout))

    assert results[0] == results[1]


def test_iOS_encrypted_backup_and_version_policy_boundaries():
    backup_enabled = {"backup_encryption": True}

    assert assess_device(
        _device(DevicePlatform.IOS, "14.8", trusted=True, properties=backup_enabled)
    ).status == DeviceStatus.UNSUPPORTED
    assert assess_device(
        _device(DevicePlatform.IOS, "15.0", trusted=True, properties=backup_enabled)
    ).status == DeviceStatus.READY
    assert assess_device(
        _device(
            DevicePlatform.IOS,
            "15.0",
            trusted=True,
            properties={"backup_encryption": False},
        )
    ).status == DeviceStatus.UNSUPPORTED
    assert assess_device(
        _device(DevicePlatform.IOS, "27.9", trusted=True, properties=backup_enabled)
    ).status == DeviceStatus.READY
    assert assess_device(
        _device(DevicePlatform.IOS, "28.0", trusted=True, properties=backup_enabled)
    ).status == DeviceStatus.UNSUPPORTED


def test_android_and_wearable_os_policy_boundaries():
    assert assess_device(
        _device(DevicePlatform.ANDROID, "9", trusted=True)
    ).status == DeviceStatus.UNSUPPORTED
    assert assess_device(
        _device(DevicePlatform.ANDROID, "10", trusted=True)
    ).status == DeviceStatus.PARTIAL
    assert assess_device(
        _device(
            DevicePlatform.ANDROID,
            "17",
            trusted=True,
            wearable_os_version="2.9",
        )
    ).status == DeviceStatus.UNSUPPORTED
    assert assess_device(
        _device(
            DevicePlatform.ANDROID,
            "17",
            trusted=True,
            wearable_os_version="3.0",
        )
    ).status == DeviceStatus.PARTIAL
    assert assess_device(
        _device(DevicePlatform.ANDROID, "18", trusted=True)
    ).status == DeviceStatus.UNSUPPORTED
    wearable = assess_device(
        _device(
            DevicePlatform.ANDROID,
            "14",
            trusted=True,
            properties={"wearable_device_detected": True},
        )
    )
    assert wearable.status == DeviceStatus.PARTIAL
    assert "Wear OS version could not be verified" in wearable.cannot_acquire[-1]


def test_untrusted_and_out_of_scope_jailbreak_devices_are_blocked():
    assert assess_device(
        _device(
            DevicePlatform.IOS,
            "17.3.2",
            trusted=True,
            jailbroken=True,
            properties={"backup_encryption": True, "chip": "A14"},
        )
    ).status == DeviceStatus.UNSUPPORTED
    assert assess_device(
        _device(DevicePlatform.ANDROID, "14", trusted=False)
    ).status == DeviceStatus.DENIED


def test_acquisition_profiles_only_allow_nonroot_android_and_nonjailbroken_iphone():
    validate_acquisition_profile(
        _device(DevicePlatform.ANDROID, "14", rooted=False),
        AcquisitionProfile.NON_ROOTED_ANDROID,
    )
    validate_acquisition_profile(
        _device(DevicePlatform.IOS, "17.0", jailbroken=False),
        AcquisitionProfile.NON_JAILBROKEN_IPHONE,
    )

    for device, profile in (
        (
            _device(DevicePlatform.ANDROID, "14", rooted=True),
            AcquisitionProfile.NON_ROOTED_ANDROID,
        ),
        (
            _device(DevicePlatform.ANDROID, "14", rooted=False),
            AcquisitionProfile.ROOTED_ANDROID,
        ),
        (
            _device(DevicePlatform.IOS, "17.0", jailbroken=True),
            AcquisitionProfile.NON_JAILBROKEN_IPHONE,
        ),
        (
            _device(DevicePlatform.IOS, "17.0", jailbroken=False),
            AcquisitionProfile.JAILBROKEN_IPHONE,
        ),
    ):
        try:
            validate_acquisition_profile(device, profile)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Profile {profile.value} should be rejected.")


def test_jailbreak_policy_matrix_boundaries():
    def assess(chip, version):
        return assess_device(
            _device(
                DevicePlatform.IOS,
                version,
                trusted=True,
                jailbroken=True,
                properties={"backup_encryption": True, "chip": chip},
            )
        )

    assert assess("A12", "18.7.1").status == DeviceStatus.PARTIAL
    assert assess("A12", "18.7.2").status == DeviceStatus.UNSUPPORTED
    assert assess("A12", "26.0.1").status == DeviceStatus.PARTIAL
    assert assess("A12", "26.0.2").status == DeviceStatus.UNSUPPORTED
    assert assess("A17+", "17.3.1").status == DeviceStatus.PARTIAL
    assert assess("A17+", "17.3.2").status == DeviceStatus.UNSUPPORTED


def test_android_export_listing_uses_only_safe_user_visible_files(monkeypatch, tmp_path):
    class MockDevice:
        def shell(self, command, timeout):
            if command.startswith("find "):
                return (
                    "/sdcard/Download/health.csv\n"
                    "/sdcard/Download/notes.txt\n"
                    "/sdcard/Download/../private.db\n"
                    "/sdcard/Documents/backup.json\n"
                    "/sdcard/Documents/bad;name.db\n"
                )
            raise AssertionError(f"Unexpected shell command: {command}")

    fake_adbutils = SimpleNamespace(
        adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())
    )
    monkeypatch.setitem(sys.modules, "adbutils", fake_adbutils)

    from live_acquisition.adapters.android import list_exports

    exports = list_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True),
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
    )
    assert not any(str(item["name"]).startswith(("Download/", "Documents/")) for item in exports)
    exports = list_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True),
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
        include_vendor_exports=True,
    )

    public_exports = [
        item["name"]
        for item in exports
        if item["kind"] == "pull"
    ]
    assert public_exports == [
        "Download/health.csv",
        "Documents/backup.json",
    ]
    property_dump = next(item for item in exports if item["name"] == "ADB/Device_Properties.txt")
    assert "full getprop property dump" in property_dump["display_name"]


def test_bluetooth_snoop_is_an_explicit_sensitive_opt_in(monkeypatch, tmp_path):
    class MockDevice:
        def shell(self, command, timeout):
            if "btsnoop_hci.log" in command:
                return "/sdcard/btsnoop_hci.log"
            if command.startswith("find "):
                return ""
            return ""

    monkeypatch.setitem(
        sys.modules,
        "adbutils",
        SimpleNamespace(adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())),
    )
    from live_acquisition.adapters.android import list_exports

    exports = list_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True),
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
    )
    snoop = next(item for item in exports if item["name"] == "ADB/Bluetooth_Snoop.log")
    assert snoop["kind"] == "pull"
    assert snoop["sensitive"] is True
    assert snoop["default_checked"] is False


def test_android_disconnect_during_export_returns_partial_status(monkeypatch, tmp_path):
    class MockDevice:
        def shell(self, command, timeout):
            if command == "find /sdcard/Download -type f":
                return "/sdcard/Download/health.csv"
            return ""

        class sync:
            @staticmethod
            def pull(_source, _destination):
                raise OSError("USB cable disconnected")

    fake_adbutils = SimpleNamespace(
        adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())
    )
    monkeypatch.setitem(sys.modules, "adbutils", fake_adbutils)

    from live_acquisition.adapters.android import acquire_exports

    result = acquire_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True),
        tmp_path / "output",
        ["Download/health.csv"],
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
        include_vendor_exports=True,
    )

    assert result.status == DeviceStatus.DISCONNECTED
    assert result.partial
    assert [path.name for path in result.files] == ["android_smartwatch_context.json"]


def test_android_export_is_hashed_after_transfer(monkeypatch, tmp_path):
    contents = b"timestamp,steps\n2026-01-01,10\n"

    class MockDevice:
        def shell(self, command, timeout):
            if command == "find /sdcard/Download -type f":
                return "/sdcard/Download/health.csv"
            if command.startswith("sha256sum "):
                return (
                    f"{hashlib.sha256(contents).hexdigest()}  "
                    "/sdcard/Download/health.csv"
                )
            if command.startswith("stat -c %Y "):
                return "1767225600"
            return ""

        class sync:
            @staticmethod
            def pull(_source, destination):
                with open(destination, "wb") as target:
                    target.write(contents)

    fake_adbutils = SimpleNamespace(
        adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())
    )
    monkeypatch.setitem(sys.modules, "adbutils", fake_adbutils)

    from live_acquisition.adapters.android import acquire_exports

    result = acquire_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True),
        tmp_path / "output",
        ["Download/health.csv"],
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
        include_vendor_exports=True,
    )

    assert result.status == DeviceStatus.PARTIAL
    assert (tmp_path / "output" / "Download" / "health.csv").read_bytes().startswith(
        b"timestamp,steps"
    )
    assert result.sha256["Download/health.csv"] == hashlib.sha256(contents).hexdigest()
    manifest = result.details["acquisition_manifest"]
    item = next(entry for entry in manifest["files"] if entry["path"] == "Download/health.csv")
    assert manifest["acquisition_method"] == "live_adb"
    assert item["acquisition_method"] == "user_export"
    assert item["device_sha256"] == item["sha256_host"]
    assert item["device_host_hash_match"] is True
    assert item["device_mtime_utc"] != "NOT_AVAILABLE"
    from live_acquisition.manifest import manifest_sha256

    assert result.details["manifest_sha256"] == manifest_sha256(manifest)


def test_android_context_checkbox_omits_context_artifact_when_unchecked(
    monkeypatch, tmp_path
):
    class MockDevice:
        def shell(self, command, timeout):
            if command == "pm list packages -3":
                return ""
            if command.startswith("find "):
                return ""
            return ""

    monkeypatch.setitem(
        sys.modules,
        "adbutils",
        SimpleNamespace(adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())),
    )
    from live_acquisition.adapters.android import acquire_exports

    result = acquire_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True, rooted=False),
        tmp_path / "output",
        [],
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
        include_device_context=False,
    )

    assert result.status == DeviceStatus.PARTIAL
    assert not any(path.name == "android_smartwatch_context.json" for path in result.files)
    assert result.details["acquisition_manifest"]["selected_options"][
        "include_device_context"
    ] is False


def test_android_context_only_capture_filters_companion_apps_and_hashes_output(
    monkeypatch, tmp_path
):
    class MockDevice:
        def shell(self, command, timeout):
            if command.startswith("find "):
                return ""
            if command == "pm list packages -3":
                return (
                    "package:com.fitbit.FitbitMobile\n"
                    "package:com.sec.android.app.shealth\n"
                        "package:com.coveiot.android.boat\n"
                        "package:com.crrepa.band.dafit\n"
                    "package:com.example.messaging\n"
                )
            if command.startswith("dumpsys package "):
                return ""
            raise AssertionError(f"Unexpected shell command: {command}")

    fake_adbutils = SimpleNamespace(
        adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())
    )
    monkeypatch.setitem(sys.modules, "adbutils", fake_adbutils)

    from live_acquisition.adapters.android import acquire_exports

    result = acquire_exports(
        _device(
            DevicePlatform.ANDROID,
            "14",
            trusted=True,
            rooted=False,
            properties={
                "ro.product.manufacturer": "Example",
                "ro.build.version.sdk": "34",
            },
        ),
        tmp_path / "output",
        [],
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
    )

    context_path = next(
        path for path in result.files if path.name == "android_smartwatch_context.json"
    )
    context = json.loads(context_path.read_text(encoding="utf-8"))
    assert result.status == DeviceStatus.PARTIAL
    assert [
        app["package"] for app in context["smartwatch_companion_packages"]
    ] == [
        "com.coveiot.android.boat",
        "com.crrepa.band.dafit",
        "com.fitbit.FitbitMobile",
        "com.sec.android.app.shealth",
    ]
    assert "com.example.messaging" not in context_path.read_text(encoding="utf-8")
    assert result.sha256[context_path.name] == hashlib.sha256(
        context_path.read_bytes()
    ).hexdigest()
    assert not any(
        "messages" in item.lower() or "notifications" in item.lower()
        for item in context
    )


def test_ios_wrong_backup_password_is_a_denied_result(monkeypatch, tmp_path):
    from live_acquisition.adapters import ios

    class IncorrectPassphraseError(Exception):
        pass

    def fail_run(coroutine):
        coroutine.close()
        raise IncorrectPassphraseError()

    monkeypatch.setattr(ios.asyncio, "run", fail_run)
    result = ios.acquire_encrypted_backup(
        _device(DevicePlatform.IOS, "17.0", trusted=True),
        tmp_path / "output",
        "never-log-this-password",
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
    )

    assert result.status == DeviceStatus.DENIED
    assert "password was rejected" in result.message
    assert "never-log-this-password" not in result.message


def test_audit_log_redacts_passwords_and_pairing_tokens(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = AcquisitionAuditLog(path)
    audit.record(
        "TEST",
        password="never-store-this",
        command="adb --password=also-secret",
        pairing_token="one-time-token",
    )

    entry = json.loads(path.read_text(encoding="utf-8"))
    serialized = json.dumps(entry)
    assert "never-store-this" not in serialized
    assert "also-secret" not in serialized
    assert "one-time-token" not in serialized
    assert serialized.count("[REDACTED]") == 3


def _request(server, method: str, path: str, *, host=None, origin=None, body=None):
    url = f"http://127.0.0.1:{server.server_address[1]}{path}"
    headers = {
        "Origin": origin or server.state.origin,
        "Host": host or server.expected_host,
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def test_helper_rejects_bad_host_and_unknown_actions(tmp_path, capsys):
    state = HelperState("https://example.test", tmp_path / "helper-audit.jsonl")
    server = LiveHelperServer(("127.0.0.1", 0), state)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _ = _request(
            server,
            "GET",
            "/v1/health",
            host="attacker.test",
        )
        assert status == 403
        status, _ = _request(
            server,
            "GET",
            "/v1/health",
            origin="https://attacker.test",
        )
        assert status == 403

        status, payload = _request(
            server,
            "POST",
            "/v1/run-command",
            body={"command": "id"},
        )
        assert status == 404
        assert b"Unsupported helper action" in payload
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    capsys.readouterr()


def test_helper_requires_and_consumes_one_time_pairing_token(tmp_path, capsys):
    state = HelperState("https://example.test", tmp_path / "helper-audit.jsonl")
    old_token = state.pairing_token

    assert state.consume_pairing_token(old_token)
    assert not state.consume_pairing_token(old_token)
    assert state.pairing_token != old_token
    capsys.readouterr()


def test_web_live_acquisition_response_field_names_match_helper():
    from live_acquisition.helper import _device_to_dict

    device = _device(
        DevicePlatform.ANDROID,
        "14",
        model="Example Watch",
        trusted=True,
    )
    response_device = _device_to_dict(device)
    assert response_device["device_id"] == "mock-device"
    assert response_device["model"] == "Example Watch"
    assert "reason" in response_device["assessment"]

    repository_root = Path(__file__).resolve().parents[2]
    main_source = (repository_root / "js" / "main.js").read_text(encoding="utf-8")
    assert "d.device_id" in main_source
    assert "d.model" in main_source
    assert "ex.name" in main_source
    assert "preview.device?.assessment?.reason" in main_source
    assert "result.details?.model" in main_source
    assert "result.details?.os_version" in main_source

    live_client_source = (repository_root / "js" / "liveAcquisitionClient.js").read_text(
        encoding="utf-8"
    )
    assert "name: entry.name" in live_client_source
    assert 'entry.name.split("/").pop()' in live_client_source


def test_android_discovery_uses_supported_adbutils_device_list_signature(
    monkeypatch, tmp_path
):
    calls = []

    class MockAdb:
        def device_list(self):
            calls.append(True)
            return []

    monkeypatch.setitem(sys.modules, "adbutils", SimpleNamespace(adb=MockAdb()))

    from live_acquisition.adapters.android import discover

    assert discover(AcquisitionAuditLog(tmp_path / "audit.jsonl")) == []
    assert calls == [True]


def test_desktop_device_discovery_waits_for_connection(monkeypatch, tmp_path):
    from desktop.workers import DeviceDiscoveryWorker
    from live_acquisition import service as acquisition_service

    device = _device(
        DevicePlatform.ANDROID, "14", device_id="connected-device", rooted=False
    )
    responses = iter(([], [device]))
    calls = []

    def discover(_platform, _audit):
        calls.append(True)
        return next(responses)

    monkeypatch.setattr(acquisition_service, "discover_devices", discover)
    worker = DeviceDiscoveryWorker(
        "android",
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
        poll_interval=0.01,
    )
    worker.start()

    assert worker.wait(2000)
    assert worker.devices == [device]
    assert len(calls) == 2
    assert worker.error is None


def test_sensitive_acquisition_items_are_not_selected_by_default(monkeypatch, tmp_path):
    class MockDevice:
        def shell(self, command, timeout):
            if command.startswith("find "):
                return ""
            raise AssertionError(f"Unexpected shell command: {command}")

    fake_adbutils = SimpleNamespace(
        adb=SimpleNamespace(device=lambda **_kwargs: MockDevice())
    )
    monkeypatch.setitem(sys.modules, "adbutils", fake_adbutils)

    from live_acquisition.adapters.android import list_exports

    exports = list_exports(
        _device(DevicePlatform.ANDROID, "14", trusted=True),
        AcquisitionAuditLog(tmp_path / "audit.jsonl"),
    )
    sensitive_names = {
        "SMS.txt",
        "Call_Logs.txt",
        "Contacts.txt",
        "User_Accounts.txt",
        "Full_Notifications.txt",
        "Notification_History_Status.txt",
        "Bugreport.zip",
        "Device_Properties.txt",
        "Third_Party_Applications.txt",
    }
    for item in exports:
        name = str(item["name"])
        if any(name.endswith(sensitive_name) for sensitive_name in sensitive_names):
            assert item["sensitive"] is True
            assert item["default_checked"] is False

    repository_root = Path(__file__).resolve().parents[2]
    main_source = (repository_root / "js" / "main.js").read_text(encoding="utf-8")
    desktop_source = (
        repository_root
        / "Wearable_Parser"
        / "desktop"
        / "pages"
        / "case_management.py"
    ).read_text(encoding="utf-8")
    assert "ex.sensitive" in main_source
    assert "Sensitive items are unticked" in desktop_source


def test_duplicate_acquisition_filenames_get_unique_targets(tmp_path):
    from live_acquisition.adapters.ios import _unique_target

    first = tmp_path / "same.txt"
    first.write_text("first", encoding="utf-8")
    second = _unique_target(first)
    assert second != first
    assert second.name == "same_2.txt"


def test_absolute_and_parent_acquisition_paths_are_rejected(tmp_path):
    from live_acquisition.helper import HelperState, _safe_relative_transfer_path

    for unsafe in ("/tmp/evidence.txt", "../evidence.txt", "a/../../evidence.txt"):
        try:
            _safe_relative_transfer_path(unsafe)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Unsafe path accepted: {unsafe}")

    state = HelperState("https://example.test", tmp_path / "audit.jsonl")
    try:
        state.add_transfer(
            tmp_path,
            [{"id": "file-1", "name": "../evidence.txt"}],
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Unsafe transfer path accepted.")
