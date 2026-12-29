$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repoRoot ".venv\Scripts\python.exe"
$previousIncludeLive = $env:WEARABLEPARSER_INCLUDE_LIVE
$buildScript = Join-Path $PSScriptRoot "build_desktop.ps1"

if (-not (Test-Path $python)) {
    throw "Create the desktop virtual environment and install requirements.txt first."
}

Push-Location $repoRoot
try {
    & $python -m pip install -r (Join-Path $repoRoot "requirements-live.txt")
    if ($LASTEXITCODE -ne 0) {
        throw "Could not install optional live-acquisition dependencies."
    }

    $env:WEARABLEPARSER_INCLUDE_LIVE = "1"
    & $buildScript
    if ($LASTEXITCODE -ne 0) {
        throw "Live-enabled desktop packaging failed."
    }
}
finally {
    if ($null -eq $previousIncludeLive) {
        Remove-Item Env:\WEARABLEPARSER_INCLUDE_LIVE -ErrorAction SilentlyContinue
    } else {
        $env:WEARABLEPARSER_INCLUDE_LIVE = $previousIncludeLive
    }
    Pop-Location
}
