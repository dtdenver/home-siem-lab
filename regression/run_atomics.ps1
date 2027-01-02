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

    # Where Invoke-AtomicRedTeam keeps the atomics. Used only to find which technique folder
    # a test lives in, because ATT&CK renumbered some techniques in 2026 (T1562.001 is now T1685).
    [string]$AtomicsFolder = 'C:\AtomicRedTeam\atomics',

    # Run only these test ids (from expected_detections.json).
    [string[]]$Only,

    # Skip the "type YES to continue" prompt.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Get-UtcStamp { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }

# Returns the technique folder that holds this test in the local atomics copy. Older copies of
# Atomic Red Team keep the Defender tests under T1562.001, newer ones under T1685.
function Resolve-AtomicId($test) {
    $candidates = @($test.technique)
    if ($test.atomic_technique_ids) { $candidates = @($test.atomic_technique_ids) }
    foreach ($c in $candidates) {
        $yaml = Join-Path $AtomicsFolder (Join-Path $c "$c.yaml")
        if ((Test-Path $yaml) -and (Select-String -Path $yaml -SimpleMatch "name: $($test.atomic_test_name)" -Quiet)) {
            return $c
        }
    }
    return $candidates[0]
}

# Prints Defender's current state so the run log shows whether Tamper Protection was on.
function Show-DefenderState($label) {
    try {
        $s = Get-MpComputerStatus
        $p = Get-MpPreference
        Write-Host ("  Defender {0}: AMRunningMode={1}, RealTimeProtectionEnabled={2}, IsTamperProtected={3}, RealtimeMonitoringOff={4}" -f `
            $label, $s.AMRunningMode, $s.RealTimeProtectionEnabled, $s.IsTamperProtected, $p.DisableRealtimeMonitoring)
        return $s
    }
    catch {
        Write-Warning "Could not read Defender status: $($_.Exception.Message)"
        return $null
    }
}

# Lists every Defender exclusion as "type: value", so leftovers can be spotted after cleanup.
# Needs an elevated session: without one, Defender hides the values.
function Get-ExclusionList {
    try { $p = Get-MpPreference } catch { return @() }
    foreach ($kind in 'ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress') {
        foreach ($value in @($p.$kind)) { if ($value) { "${kind}: $value" } }
    }
}

# Lists the Defender policy values an attacker would use to turn protections off, as "path|name|value".
# A clean unmanaged PC has none of these.
$PolicyRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
function Get-PolicyValueList {
    foreach ($key in $PolicyRoot, "$PolicyRoot\Real-Time Protection", "$PolicyRoot\Spynet") {
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($name in $item.GetValueNames()) {
            if ($name -match '^(Disable\w+|SpynetReporting)$') { "$key|$name|$($item.GetValue($name))" }
        }
    }
}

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
    $atomicId = Resolve-AtomicId $t
    $isDefenderTest = $t.id -like '*defender*'
    $defenderBefore = $null
    $exclusionsBefore = @()
    $policyBefore = @()
    if ($isDefenderTest) {
        $defenderBefore = Show-DefenderState 'before'
        $exclusionsBefore = @(Get-ExclusionList)
        $policyBefore = @(Get-PolicyValueList)
    }
    $start = Get-UtcStamp
    $status = 'executed'
    $errorText = $null
    try {
        Invoke-AtomicTest $atomicId -TestNames $t.atomic_test_name
        # Cleanup is part of the test: T1136.001's delete step is what produces Event 4726,
        # and the Defender test's cleanup turns every protection back on.
        Invoke-AtomicTest $atomicId -TestNames $t.atomic_test_name -Cleanup
    }
    catch {
        $status = 'error'
        $errorText = $_.Exception.Message
        Write-Warning "Test raised an error: $errorText"
    }
    if ($t.id -eq 'T1562.001-defender-policy') {
        # The Atomic cleanup sets DisableAntiSpyware to 0 but leaves the value behind. If it wasn't
        # there before, delete it, so the laptop ends the test exactly as it started.
        $wasThere = @($policyBefore | Where-Object { $_ -like "$PolicyRoot|DisableAntiSpyware|*" }).Count -gt 0
        if (-not $wasThere) {
            Remove-ItemProperty -LiteralPath $PolicyRoot -Name DisableAntiSpyware -ErrorAction SilentlyContinue
        }
    }
    $end = Get-UtcStamp
    if ($isDefenderTest) {
        $after = Show-DefenderState 'after cleanup'
        if ($after -and -not $after.RealTimeProtectionEnabled) {
            Write-Warning 'Defender real-time protection is still OFF after cleanup. Turn it back on in Windows Security > Virus & threat protection, then check with Get-MpComputerStatus.'
        }
        $leftover = @(Get-ExclusionList | Where-Object { $exclusionsBefore -notcontains $_ })
        if ($leftover.Count -gt 0) {
            Write-Warning "Cleanup left a Defender exclusion behind: $($leftover -join '; '). Remove it with Remove-MpPreference."
        }
        $leftoverPolicy = @(Get-PolicyValueList | Where-Object { $policyBefore -notcontains $_ })
        if ($leftoverPolicy.Count -gt 0) {
            Write-Warning "A Defender policy value changed and was not restored: $($leftoverPolicy -join '; '). Put it back before you restart this laptop."
        }
    }
    $results += [ordered]@{
        id         = $t.id
        technique  = $t.technique
        atomic_id  = $atomicId
        atomic_test_name = $t.atomic_test_name
        start_utc  = $start
        end_utc    = $end
        status     = $status
        error      = $errorText
        defender_tamper_protected = if ($defenderBefore) { [bool]$defenderBefore.IsTamperProtected } else { $null }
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
