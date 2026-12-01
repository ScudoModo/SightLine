<#
  eval.ps1 - score the produced incidents against the labeled answer key.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { throw 'Run scripts\bootstrap.ps1 first.' }
Set-Location $root
& $py -m app.cli eval
exit $LASTEXITCODE
