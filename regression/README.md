# Detection regression test

A repeatable test that proves the lab's detections still work. It reruns the seven Atomic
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
| `replay_windows_event.py` | Replays saved Windows events through the manager's real Windows decoder, to unit-test a rule without running an attack. See [Testing a rule without an attack](#testing-a-rule-without-an-attack). |
| `samples/` | Sample events for the replay tool: the Defender-tampering attempt, its cleanup (must not alert), Defender Events 5001 and 5013, and the Sysmon Event 1 that built-in rules mis-classify. Placeholder host names only. |

## What each check covers

| Test | ATT&CK | Expected rule | What a pass proves |
|------|--------|---------------|--------------------|
| Create a new user in a command prompt | T1136.001 Create Account: Local Account | 60109 (Event 4720), 60111 (Event 4726, from cleanup) | Account creation and deletion both reach the SIEM |
| Scheduled Task Startup Script | T1053.005 Scheduled Task | 60228 (Event 4698) | Task-creation auditing is still on and the Security channel is still shipped |
| Reg Key Run | T1547.001 Registry Run Keys | 92302 (Sysmon Event 13, reg.exe) | Sysmon registry monitoring still covers Run keys |
| PowerShell Command Execution | T1059.001 PowerShell, T1027 Obfuscation | **100100** (custom) | Encoded PowerShell from a `cmd.exe` parent is still caught, the gap built-in 92057 leaves |
| PowerShell Invoke Known Malicious Cmdlets | T1059.001 PowerShell | **100101** (custom) | Script block logging (4104) still flows and the cmdlet-name rule still matches |
| Dump LSASS.exe Memory using comsvcs.dll | T1003.001 LSASS Memory | **100102** (custom) | The attempt is detected even though RunAsPPL blocks the dump |
| Tamper with Windows Defender ATP PowerShell | T1562.001 Impair Defenses: Disable or Modify Tools (T1685 in current ATT&CK) | **100103** (custom); optional 100104 / 100105 | An attempt to switch off Defender is caught from the script block log, whether or not Tamper Protection blocks it |

**Optional outcome rules.** A rule marked `"required": false` in `expected_detections.json`
is reported but not scored. The Defender test uses this for its two outcome rules, because
only one of them can fire, depending on the victim's Tamper Protection setting:

- **100104** (Defender Event 5001): real-time protection really was turned off. Expected when Tamper Protection is off.
- **100105** (Defender Event 5013): Tamper Protection blocked the change. Expected when Tamper Protection is on, the Windows 11 default.

Either way, 100103 must fire, because it detects the *attempt*. The run manifest records
`defender_tamper_protected` so the report can be read alongside the setting that was in force.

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
cd C:\path\to\home-siem-lab\regression
Import-Module C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1
.\run_atomics.ps1 -ExpectedHost <VICTIM_HOSTNAME>
```

Type `YES` at the prompt. It takes about 5 minutes with the 30-second pause between
tests. Prerequisites were fetched during your original run; if one is missing, run
`Invoke-AtomicTest <technique> -TestNames "<name>" -GetPrereqs` first.

To rerun one test: `.\run_atomics.ps1 -ExpectedHost <VICTIM_HOSTNAME> -Only T1059.001-encoded-powershell`

**The Defender test.** It runs `Set-MpPreference` to turn off real-time, behavior, script
and block-at-first-seen protection, and its cleanup turns all four back on. The script
prints Defender's state before the test and after cleanup, and warns if real-time
protection is still off. In 2026 ATT&CK renumbered this technique to T1685, and newer
Atomic Red Team copies moved the test there, so the script looks in both
`atomics\T1562.001` and `atomics\T1685` and uses whichever has it. If a third-party
antivirus is installed, Defender runs in passive mode and the command may error; 100103
still fires, because PowerShell logs the script block before it runs.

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
| 100101 and 100103 both fail | Script block logging is off, or the agent stopped collecting `Microsoft-Windows-PowerShell/Operational` |
| 100103 passes but 100104 and 100105 are both "not seen" | The agent isn't collecting `Microsoft-Windows-Windows Defender/Operational`, or Defender is in passive mode because another antivirus is active (`Get-MpComputerStatus`, look at `AMRunningMode`) |
| One custom rule fails | `local_rules.xml` was overwritten or has an XML error (`/var/ossec/bin/wazuh-analysisd -t`) |

## Testing a rule without an attack

`wazuh-logtest` can't test Windows rules: it decodes a pasted event with the generic JSON
decoder, so Wazuh's Windows base rule 60000, and every Windows rule under it, never
matches. `replay_windows_event.py` sends a saved event into the manager's own analysis
queue in the format the Windows agent uses, so it goes through the real
`windows_eventchannel` decoder and the full ruleset.

On the Wazuh manager:

```bash
sudo /var/ossec/framework/python/bin/python3 replay_windows_event.py samples/*.xml
sudo tail -n 40 /var/ossec/logs/alerts/alerts.log | grep -E "Rule: (100103|100104|100105|92027)"
```

The replayed alerts carry the manager's own agent (ID 000), so they never count toward a
regression run. To replay a real event, open it in Event Viewer, Details tab, XML View,
copy the XML into a file, and pass that file to the script.

Expected results on Wazuh 4.9.2:

| Sample | Expected rule |
|--------|---------------|
| `4104_set_mppreference_disable.xml` | 100103 |
| `4104_cleanup_reenable.xml` | no alert (setting values back to 0 must not fire) |
| `defender_5001_rtp_disabled.xml` | 100104 |
| `defender_5013_tamper_blocked.xml` | 100105 |
| `sysmon1_set_mppreference_powershell_parent.xml` | 92027 (built-in "PowerShell spawned PowerShell"), *not* Defender rule 92008. This is the gap 100103 closes |

## Incidents

### 2026-12-20: every detection "failed" because the SIEM's clock was wrong

**Symptom.** Run `20261220-185733` scored 0/6 tests and 0/7 rules, with a clean
false-positive check. Every atomic executed on the victim laptop, but
`check_detections.py` found no alerts in the run window. The Wazuh dashboard did show
the alerts, stamped roughly 2 to 2.5 hours earlier than they actually happened.

**Root cause.** The Wazuh VM's clock was running slow after a Hyper-V checkpoint
restore. Wazuh stamps each alert with the manager's time, not the endpoint's, so every
alert landed hours before the test windows the script was querying. The detections
themselves were fine; the timeline was broken.

**Fix.**

1. Hyper-V Manager > VM Settings > Integration Services: enable **Time synchronization**.
2. On the Wazuh VM:
   ```bash
   sudo apt install -y chrony
   sudo systemctl enable --now chrony
   sudo chronyc makestep        # step the clock now instead of slewing slowly
   timedatectl                  # confirm "System clock synchronized: yes"
   ```

**Verification.** Rerun `20261220-192525` scored 6/6 tests and 7/7 rules, with a clean
false-positive check and a maximum clock skew of 2 s. The Dec 16 baseline run
(`20261216-231235`) had also passed 6/6, which confirms the drop was environmental,
not a detection regression.

**Lesson learned.** Check `timedatectl` on the Wazuh VM after every checkpoint
restore. The incident showed why the clock-skew check matters: a SIEM with a wrong clock
fails silently. Here the skew check had nothing to measure, because no alerts landed in
the run window, and that empty query window is what exposed the drift.
