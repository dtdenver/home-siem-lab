# Detection regression test

A repeatable test that proves the lab's detections still work. It reruns the six Atomic
Red Team simulations on the isolated victim laptop, then asks the Wazuh indexer whether
every expected rule fired, and produces a pass/fail score and a report.

This is the "golden dataset" idea from software testing applied to a SIEM: a fixed set
of known-bad inputs, each with a known expected alert. If a Wazuh upgrade, a Sysmon
config change, a Windows update or an agent problem silently breaks a detection, this
test is what notices.

## How it works

```
victim laptop                         control laptop / Mac Mini
-------------                         -------------------------
run_atomics.ps1                       check_detections.py
  reads expected_detections.json        reads expected_detections.json + the manifest
  runs each Atomic test + cleanup       queries the Wazuh indexer per test window
  writes runs/run-<id>.json  ───copy──▶ scores pass/fail, writes reports/regression-<id>.md
```

The two halves are split on purpose: the attacked machine never holds the SIEM's
credentials.

| File | Purpose |
|------|---------|
| `expected_detections.json` | The golden dataset: each test and the rule IDs that must fire. One source of truth for both scripts. |
| `run_atomics.ps1` | Runs the tests on the victim and records UTC start/end times. Refuses to run on any other host. |
| `check_detections.py` | Queries the indexer, scores the run, checks false positives and clock skew. Python standard library only. |
| `.env.example` | Placeholder settings. Copy to `.env`, which is git-ignored. |

## What each check covers

| Test | ATT&CK | Expected rule | What a pass proves |
|------|--------|---------------|--------------------|
| Create a new user in a command prompt | T1136.001 Create Account: Local Account | 60109 (Event 4720), 60111 (Event 4726, from cleanup) | Account creation and deletion both reach the SIEM |
| Scheduled Task Startup Script | T1053.005 Scheduled Task | 60228 (Event 4698) | Task-creation auditing is still on and the Security channel is still shipped |
| Reg Key Run | T1547.001 Registry Run Keys | 92302 (Sysmon Event 13, reg.exe) | Sysmon registry monitoring still covers Run keys |
| PowerShell Command Execution | T1059.001 PowerShell, T1027 Obfuscation | **100100** (custom) | Encoded PowerShell from a `cmd.exe` parent is still caught, the gap built-in 92057 leaves |
| PowerShell Invoke Known Malicious Cmdlets | T1059.001 PowerShell | **100101** (custom) | Script block logging (4104) still flows and the cmdlet-name rule still matches |
| Dump LSASS.exe Memory using comsvcs.dll | T1003.001 LSASS Memory | **100102** (custom) | The attempt is detected even though RunAsPPL blocks the dump |

Two extra health checks run every time:

- **False positives.** If a control agent is configured, the custom rules must not fire
  on the control laptop during the run. A detection that fires everywhere isn't a detection.
- **Clock skew.** Each alert's endpoint event time is compared with the manager's
  timestamp. More than 60 seconds raises a warning, because clock drift once hid alerts
  in this lab.

A test passes only when every expected rule for it fired at least once inside that
test's time window (start minus 60 s to end plus 120 s by default). The script exits
with 0 for all-pass, 1 for any failure, 2 for a setup problem, so it can run on a schedule.

## Running it

### 1. Confirm the golden dataset matches what you ran

Open `expected_detections.json` and compare each `atomic_test_name` and `rule_id` with
`attack-simulations/results.md`. The rule IDs are from Wazuh 4.9's built-in ruleset
(60109, 60111, 60228, 92302). If your results show a different rule ID, change it here.

### 2. On the victim laptop (elevated PowerShell)

Revert to your clean state first if you use one, and make sure the Wazuh agent is running.

```powershell
cd C:\path\to\home-siem-lab\detection-regression
Import-Module C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1
.\run_atomics.ps1 -ExpectedHost <VICTIM_HOSTNAME>
```

Type `YES` at the prompt. It takes about 4 minutes with the 30-second pause between
tests. Prerequisites were fetched during your original run; if one is missing, run
`Invoke-AtomicTest <technique> -TestNames "<name>" -GetPrereqs` first.

To rerun one test: `.\run_atomics.ps1 -ExpectedHost <VICTIM_HOSTNAME> -Only T1059.001-encoded-powershell`

### 3. Copy the manifest

Copy `runs\run-<id>.json` to the `regression/` folder on the machine where you run the
triage tool. It contains the victim's hostname, so `runs/` is git-ignored.

### 4. On the control laptop or Mac Mini

```bash
cd home-siem-lab/regression
cp .env.example .env          # then edit .env with your real values
python3 check_detections.py --manifest run-<id>.json
```

If the indexer uses its self-signed certificate, either set `WAZUH_INDEXER_CA` to a copy
of `root-ca.pem` from the Wazuh server (preferred), or add `--insecure` for the lab.

The script polls for up to 5 minutes while alerts are still being ingested, prints the
score, and writes `reports/regression-<id>.md` plus a `.json` version.

### 5. Commit the report

The Markdown report holds no hostnames, IPs or credentials, so it is safe to commit:

```bash
git add regression/ && git commit -m "Add detection regression test and first report"
```

## When a test fails

| Symptom | Likely cause |
|---------|--------------|
| Every test fails | Agent disconnected, wrong `WAZUH_VICTIM_AGENT`, or the Wazuh VM clock drifted (`timedatectl`) |
| Only Sysmon-based tests fail (92302, 100100, 100102) | Sysmon stopped or its config was replaced |
| Only 60109/60111/60228 fail | Windows audit policy changed (`auditpol /get /category:*`) |
| Only 100101 fails | PowerShell script block logging is off |
| One custom rule fails | `local_rules.xml` was overwritten or has an XML error (`/var/ossec/bin/wazuh-analysisd -t`) |
