<#
.SYNOPSIS
    Detection regression test, part 1: run the lab's Atomic Red Team tests on the
    isolated victim laptop and record exactly when each one ran.

.DESCRIPTION
    Reads the test list from expected_detections.json, runs each Atomic test with
    Invoke-AtomicTest, runs its cleanup, and writes a run manifest (JSON) with the
    UTC start and end time of every test. check_detections.py then uses that manifest
    to ask the Wazuh indexer whether the expected rule fired inside each window.

    This script never talks to the SIEM and holds no credentials. The attacked host
    should not carry the keys to the system that watches it.

    SAFETY: refuses to run unless the computer name matches -ExpectedHost, so it
    cannot be run by accident on the control laptop or any machine outside the lab.

.EXAMPLE
    .\run_atomics.ps1 -ExpectedHost VICTIM-HOSTNAME
.EXAMPLE
    .\run_atomics.ps1 -ExpectedHost VICTIM-HOSTNAME -Only T1059.001-encoded-powershell -Force
#>
[CmdletBinding()]
param(
    # Computer name of the isolated victim laptop. The script stops if this does not match.
    [Parameter(Mandatory = $true)]
    [string]$ExpectedHost,

    [string]$ExpectedFile = (Join-Path $PSScriptRoot 'expected_detections.json'),

    [string]$OutDir = (Join-Path $PSScriptRoot 'runs'),

    # Seconds to wait between tests so each test's alerts land in their own time window.
    [int]$PauseSeconds = 30,

    # Run only these test ids (from expected_detections.json).
    [string[]]$Only,

    # Skip the "type YES to continue" prompt.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Get-UtcStamp { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }

# --- Safety checks -----------------------------------------------------------
if ($env:COMPUTERNAME -ne $ExpectedHost) {
    Write-Error "This computer is '$($env:COMPUTERNAME)', not the victim '$ExpectedHost'. Refusing to run attack simulations here."
    exit 2
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run this from an elevated (Administrator) PowerShell. Several tests need admin rights.'
    exit 2
}

if (-not (Get-Command Invoke-AtomicTest -ErrorAction SilentlyContinue)) {
    Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -ErrorAction SilentlyContinue
    if (-not (Get-Command Invoke-AtomicTest -ErrorAction SilentlyContinue)) {
        Write-Error 'Invoke-AtomicTest is not available. Import the Invoke-AtomicRedTeam module first.'
        exit 2
    }
}

$expected = Get-Content -Raw -Path $ExpectedFile | ConvertFrom-Json
$tests = @($expected.tests)
if ($Only) { $tests = @($tests | Where-Object { $Only -contains $_.id }) }
if ($tests.Count -eq 0) { Write-Error 'No tests selected.'; exit 2 }

Write-Host ''
Write-Host "About to run $($tests.Count) Atomic Red Team test(s) on $($env:COMPUTERNAME):" -ForegroundColor Yellow
$tests | ForEach-Object { Write-Host "  - $($_.technique)  $($_.atomic_test_name)" }
if (-not $Force) {
    $answer = Read-Host 'This simulates attacker behaviour on this machine. Type YES to continue'
    if ($answer -cne 'YES') { Write-Host 'Cancelled.'; exit 0 }
}

# --- Run ---------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$runId = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$results = @()

$i = 0
foreach ($t in $tests) {
    $i++
    Write-Host ''
    Write-Host "[$i/$($tests.Count)] $($t.id): $($t.atomic_test_name)" -ForegroundColor Cyan
    $start = Get-UtcStamp
    $status = 'executed'
    $errorText = $null
    try {
        Invoke-AtomicTest $t.technique -TestNames $t.atomic_test_name
        # Cleanup is part of the test: T1136.001's delete step is what produces Event 4726.
        Invoke-AtomicTest $t.technique -TestNames $t.atomic_test_name -Cleanup
    }
    catch {
        $status = 'error'
        $errorText = $_.Exception.Message
        Write-Warning "Test raised an error: $errorText"
    }
    $end = Get-UtcStamp
    $results += [ordered]@{
        id         = $t.id
        technique  = $t.technique
        atomic_test_name = $t.atomic_test_name
        start_utc  = $start
        end_utc    = $end
        status     = $status
        error      = $errorText
    }
    if ($i -lt $tests.Count -and $PauseSeconds -gt 0) {
        Write-Host "Waiting $PauseSeconds s before the next test..."
        Start-Sleep -Seconds $PauseSeconds
    }
}

$manifest = [ordered]@{
    run_id      = $runId
    host        = $env:COMPUTERNAME
    started_utc = $results[0].start_utc
    ended_utc   = $results[-1].end_utc
    tests       = $results
}

$manifestPath = Join-Path $OutDir "run-$runId.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $manifestPath -Encoding UTF8

Write-Host ''
Write-Host "Done. Manifest written to $manifestPath" -ForegroundColor Green
Write-Host 'Copy it to the machine that runs check_detections.py, then run:'
Write-Host "  python3 check_detections.py --manifest run-$runId.json"
