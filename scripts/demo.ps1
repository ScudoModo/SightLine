<#
  demo.ps1 - seed, run the pipeline, then serve the dashboard.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { & (Join-Path $PSScriptRoot 'bootstrap.ps1') }
Set-Location $root

Write-Host '== seeding fixture ==' -ForegroundColor Cyan
& $py -m app.cli seed

Write-Host '== running detection + triage ==' -ForegroundColor Cyan
& $py -m app.cli run

Write-Host '== starting dashboard on http://127.0.0.1:8000 ==' -ForegroundColor Cyan
Start-Process 'http://127.0.0.1:8000'
& $py -m app.cli serve
