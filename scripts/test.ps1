<#
  test.ps1 - run the full test suite.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { throw 'Run scripts\bootstrap.ps1 first.' }
Set-Location $root
& $py -m pytest -q
exit $LASTEXITCODE
