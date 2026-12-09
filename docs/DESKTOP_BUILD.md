# Building the Windows desktop application

Wearable Parser is distributed as a native desktop application; there is no
website or Streamlit runtime.

From the project root, run:

```powershell
.\scripts\build_desktop.ps1
```

The script uses `.venv\Scripts\python.exe` when available (otherwise `python`).
Install the desktop dependencies first if PyInstaller is not installed:

```powershell
python -m pip install -r requirements-desktop.txt
```

The runnable application is created at
`dist\WearableParser\WearableParser.exe`. Keep the whole `WearableParser`
folder when moving or sharing the build; the executable depends on files beside
it.

Downloading or extracting a folder cannot safely run an installer automatically.
For a Windows source checkout, run this one-time setup script after extraction:

```powershell
.\scripts\setup_windows.ps1
```

It installs the framework dependencies, `binwalk3`, 7-Zip, `file`, ExifTool,
Sysinternals `strings`, and Wireshark (which provides `tshark` and `editcap`).
WinGet and Python 3.11+ are required. The current unblob release has no Windows
wheel, so the script reports it as optional and does not attempt a source build.
The framework also resolves tools from the `tools` folder beside the
application, standard Windows install directories, or `PATH`.

`.pcap` and `.pcapng` files are inspected with `tshark` for packet, protocol,
endpoint, DNS, TLS, and supported BLE details. Up to 100 raw packet payloads
(16 MiB total) are written under the case's `derived` folder and registered as
derived evidence. Other non-CSV/JSON/XLSX evidence is sent through available
file identification, ExifTool metadata, printable-string, and Binwalk
signature checks. Binary candidates are also offered to unblob when it is
available; 7-Zip inventories and extracts applicable archives. These are
bounded triage results, not a guarantee that every proprietary format can be
decoded. Realm records still require an app/version-specific Realm decoder.
