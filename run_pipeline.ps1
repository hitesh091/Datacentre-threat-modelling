<#
.SYNOPSIS
One-command runner for SL5-ThreatBench (Track 2: Threat Modelling).

.EXAMPLE
.\run_pipeline.ps1 -Mode test
.\run_pipeline.ps1 -Mode dryrun
.\run_pipeline.ps1 -Mode run -Provider google_ai_studio -Models gemini-3.8-flash,gemini-4-hydrogen
.\run_pipeline.ps1 -Mode run -Provider gemini_cli -Models gemini-3.8-flash,gemini-4-hydrogen
.\run_pipeline.ps1 -Mode report -Author "Your Name" -Affiliation "Your Lab"
#>
param(
    [ValidateSet("test", "dryrun", "run", "report", "all")]
    [string]$Mode = "test",
    [ValidateSet("google_ai_studio", "gemini_cli")]
    [string]$Provider = "google_ai_studio",
    [string[]]$Models = @("gemini-3.8-flash", "gemini-4-hydrogen"),
    [int]$NRuns = 3,
    [int]$Rpm = 3,
    [string]$Author = "[Author Name]",
    [string]$Affiliation = "[Affiliation]",
    [string]$RepoUrl = "https://github.com/hitesh091/datacenter-threat-modelling"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Join-Path $Root ".venv\Scripts\python.exe"
$env:PYTHONPATH = Join-Path $Root "src"

if ($Mode -eq "test" -or $Mode -eq "all") {
    Write-Host ">>> Running pytest suite..." -ForegroundColor Cyan
    & $Py -m pytest (Join-Path $Root "tests\test_tm_pipeline.py") -v
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Mode -eq "dryrun") {
    Write-Host ">>> Running full offline pipeline dry run (exp1..exp5 + plots)..." -ForegroundColor Cyan
    & $Py (Join-Path $Root "scripts\dryrun_all.py")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Mode -eq "run" -or $Mode -eq "all") {
    Write-Host ">>> Running all 5 LangGraph Track 2 experiments..." -ForegroundColor Cyan
    & $Py (Join-Path $Root "scripts\run_all.py") --provider $Provider --models $Models --n-runs $NRuns --rpm $Rpm
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Mode -eq "report" -or $Mode -eq "all") {
    Write-Host ">>> Building Apart Research Track 2 Submission Report..." -ForegroundColor Cyan
    & $Py (Join-Path $Root "scripts\build_report.py") --author $Author --affiliation $Affiliation --repo-url $RepoUrl
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
