<#
  demo.ps1 - seed, run the pipeline, then serve the Sightline console.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { & (Join-Path $PSScriptRoot 'bootstrap.ps1') }
Set-Location $root

$port = if ($env:SIGHTLINE_PORT) { [int]$env:SIGHTLINE_PORT } elseif ($env:SOC_PORT) { [int]$env:SOC_PORT } else { 8000 }
$url = "http://127.0.0.1:$port"

Write-Host '== seeding fixture ==' -ForegroundColor Cyan
& $py -m app.cli seed

Write-Host '== running detection + triage ==' -ForegroundColor Cyan
& $py -m app.cli run

Write-Host "== starting Sightline on $url ==" -ForegroundColor Cyan
Start-Job -ScriptBlock { param($u) Start-Sleep -Seconds 3; Start-Process $u } -ArgumentList $url | Out-Null
& $py -m app.cli serve --port $port
