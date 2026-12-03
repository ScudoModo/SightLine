<#
  bootstrap.ps1 - create the venv, install dependencies, seed the database.
  Works with any Python 3.10+ on PATH (or the standard per-user install).
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$venvPy = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPy)) {
    $base = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $base) {
        $candidates = @(
            (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe')
        )
        $base = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $base) {
        throw 'Python 3.10+ not found. Install it from https://python.org and re-run bootstrap.'
    }

    $version = & $base -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
    $ok = & $base -c "import sys; print(1 if sys.version_info >= (3, 10) else 0)"
    if ($ok -ne '1') { throw "Python $version found, but 3.10+ is required." }
    Write-Host "Creating venv with Python $version ($base)"
    & $base -m venv .venv
}

Write-Host 'Installing dependencies...'
& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install -r requirements.txt --quiet

Write-Host 'Checking the environment...'
& $venvPy -m app.cli doctor --allow-fallback

Write-Host 'Seeding fixture...'
& $venvPy -m app.cli seed

Write-Host ''
Write-Host 'Sightline is ready. Next:'
Write-Host '  .\scripts\demo.ps1     # seed, triage and open the console'
Write-Host '  .\scripts\test.ps1     # run the test suite'
Write-Host '  .\scripts\eval.ps1     # score against the answer key'
