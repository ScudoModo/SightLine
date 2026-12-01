<#
  bootstrap.ps1 - create the venv, install dependencies, seed the database.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$venvPy = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPy)) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'),
        'python.exe'
    )
    $base = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $base) { throw 'Python 3.12 not found. Install it, then re-run bootstrap.' }
    Write-Host "Creating venv with $base"
    & $base -m venv .venv
}

Write-Host 'Installing dependencies...'
& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install -r requirements.txt --quiet

Write-Host 'Seeding fixture...'
& $venvPy -m app.cli seed

Write-Host ''
Write-Host 'Ready. Next:'
Write-Host '  .\scripts\demo.ps1     # full demo + dashboard'
Write-Host '  .\scripts\test.ps1     # run the test suite'
Write-Host '  .\scripts\eval.ps1     # score against the answer key'
