param(
    [Parameter(Mandatory = $true)]
    [string]$Origin
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $repoRoot ".venv-live"
$python = Join-Path $venv "Scripts\python.exe"
$requirements = Join-Path $repoRoot "requirements-live.txt"

if (-not (Test-Path $python)) {
    $systemPython = (Get-Command python -ErrorAction Stop).Source
    & $systemPython -m venv $venv
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create the optional live-helper environment."
    }
}

& $python -m pip install -r $requirements
if ($LASTEXITCODE -ne 0) {
    throw "Could not install or update the optional live-acquisition dependencies."
}

Push-Location $repoRoot
try {
    & $python -m live_acquisition.helper --origin $Origin
    if ($LASTEXITCODE -ne 0) {
        throw "The live helper exited with code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}
