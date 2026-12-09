$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$toolsDir = Join-Path $repoRoot "tools"
$toolVenv = Join-Path $toolsDir "python-tools"
$stringTool = Join-Path $toolsDir "strings.exe"
$stringArchive = Join-Path $env:TEMP "WearableParser-Strings.zip"

if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    throw "WinGet is required. Install or update 'App Installer' from Microsoft Store, then rerun this script."
}

$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCommand) {
    throw "Python 3.11 or newer is required. Install Python and rerun this script."
}

$pythonVersion = & python -c "import sys; print(sys.version_info >= (3, 11))"
if ($LASTEXITCODE -ne 0 -or $pythonVersion -ne "True") {
    throw "Python 3.11 or newer is required."
}

$frameworkPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $frameworkPython)) {
    & python -m venv (Join-Path $repoRoot ".venv")
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create the framework virtual environment."
    }
}

& $frameworkPython -m pip install -r (Join-Path $repoRoot "requirements-desktop.txt")
if ($LASTEXITCODE -ne 0) {
    throw "Could not install Wearable Parser framework dependencies."
}

New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null
if (-not (Test-Path (Join-Path $toolVenv "Scripts\python.exe"))) {
    & $frameworkPython -m venv $toolVenv
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create the forensic-tools virtual environment."
    }
}

$toolPython = Join-Path $toolVenv "Scripts\python.exe"
& $toolPython -m pip install binwalk3
if ($LASTEXITCODE -ne 0) {
    throw "Could not install binwalk3."
}

$packages = @(
    "7zip.7zip",
    "GnuWin32.File",
    "OliverBetz.ExifTool",
    "WiresharkFoundation.Wireshark"
)
$failedPackages = @()
foreach ($package in $packages) {
    & winget install --id $package --exact --accept-source-agreements `
        --accept-package-agreements --disable-interactivity
    if ($LASTEXITCODE -ne 0) {
        $failedPackages += $package
    }
}

try {
    Invoke-WebRequest `
        -Uri "https://download.sysinternals.com/files/Strings.zip" `
        -OutFile $stringArchive `
        -UseBasicParsing
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($stringArchive)
    try {
        $entry = $archive.GetEntry("strings.exe")
        if (-not $entry) {
            throw "The official Sysinternals archive did not contain strings.exe."
        }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile(
            $entry,
            $stringTool,
            $true
        )
    }
    finally {
        $archive.Dispose()
    }
}
finally {
    if (Test-Path $stringArchive) {
        Remove-Item -LiteralPath $stringArchive -Force
    }
}

if ($failedPackages.Count -gt 0) {
    throw "WinGet could not install: $($failedPackages -join ', '). Rerun after resolving these package errors."
}

Write-Output "Wearable Parser dependencies and supported Windows forensic tools are installed."
Write-Warning "unblob is not installed by this Windows setup; its current release does not provide a Windows wheel."
Write-Output "Restart PowerShell or Wearable Parser before analysing files so updated PATH entries are visible."
