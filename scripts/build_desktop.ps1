$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    $python = (Get-Command python -ErrorAction Stop).Source
}

Push-Location $repoRoot
try {
    # Use the curated spec (onedir, excludes, bundled demo subset) - never raw CLI flags,
    # which pull in pyarrow/scipy/Qt Quick and inflate the build to ~330 MB.
    & $python -m PyInstaller --noconfirm --clean WearableParser.spec
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed with exit code $LASTEXITCODE."
    }

    $exe = Join-Path $repoRoot "dist\WearableParser\WearableParser.exe"
    if (-not (Test-Path $exe)) {
        throw "Build completed but the expected executable was not found: $exe"
    }

    $sizeMB = (Get-ChildItem (Join-Path $repoRoot "dist\WearableParser") -Recurse -File |
        Measure-Object Length -Sum).Sum / 1MB
    Write-Output ("Desktop application created: {0} ({1:N1} MB)" -f $exe, $sizeMB)
    if ($sizeMB -gt 120) {
        Write-Warning ("Distribution exceeds the 120 MB target ({0:N1} MB)." -f $sizeMB)
    }
}
finally {
    Pop-Location
}
