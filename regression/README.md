# Detection regression test

A repeatable test that proves the lab's detections still work. It reruns the nine Atomic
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
| `samples/` | Sample events for the replay tool: the Defender-tampering attempt, its cleanup (must not alert), Defender Events 5001 and 5013, exclusion changes (Event 5007), policy registry changes (Sysmon Events 12 and 13), threats Defender blocked, and the Sysmon Event 1 that built-in rules mis-classify. Placeholder host names only. |

## What each check covers

| Test | ATT&CK | Expected rule | What a pass proves |
|------|--------|---------------|--------------------|
| Create a new user in a command prompt | T1136.001 Create Account: Local Account | 60109 (Event 4720), 60111 (Event 4726, from cleanup) | Account creation and deletion both reach the SIEM |
| Scheduled Task Startup Script | T1053.005 Scheduled Task | 60228 (Event 4698) | Task-creation auditing is still on and the Security channel is still shipped |
| Reg Key Run | T1547.001 Registry Run Keys | 92302 (Sysmon Event 13, reg.exe) | Sysmon registry monitoring still covers Run keys |
| PowerShell Command Execution | T1059.001 PowerShell, T1027 Obfuscation | **100100** (custom) | Encoded PowerShell from a `cmd.exe` parent is still caught, the gap built-in 92057 leaves |
| PowerShell Invoke Known Malicious Cmdlets | T1059.001 PowerShell | **100101** (custom) | Script block logging (4104) still flows and the cmdlet-name rule still matches |
| Dump LSASS.exe Memory using comsvcs.dll | T1003.001 LSASS Memory | **100102** (custom) | The attempt is detected even though RunAsPPL blocks the dump |
| Tamper with Windows Defender ATP PowerShell | T1562.001 Impair Defenses: Disable or Modify Tools (T1685 in current ATT&CK) | **100103** (custom); optional 100104 / 100105 | An attempt to switch off Defender is caught from the script block log, whether or not Tamper Protection blocks it. If Defender stops PowerShell from starting at all, 100111 catches it instead |
| Tamper with Windows Defender Evade Scanning -Folder | T1562.001 Impair Defenses: Disable or Modify Tools (T1685 in current ATT&CK) | **100112** and **100113** (custom); optional 100114 | A new Defender exclusion is caught both as a command and as a configuration change, and the alert names the excluded folder |
| Tamper with Windows Defender Registry | T1562.001 Impair Defenses: Disable or Modify Tools (T1685 in current ATT&CK), T1112 Modify Registry | **100116** and **100118** (custom); optional 100117 / 100105 / 100104 | An attempt to turn Defender off through its policy registry key is caught from the script, and the alert on the registry write names the value and the program |

**Optional outcome rules.** A rule marked `"required": false` in `expected_detections.json`
is reported but not scored. The Defender test uses this for its two outcome rules, because
at most one of them should fire, depending on the victim's Defender settings:

- **100104** (Defender Event 5001): real-time protection really was turned off. Expected when Tamper Protection is off and real-time protection was on before the test. If it was already off, nothing changes, so there is no event to log.
- **100105** (Defender Event 5013): Tamper Protection blocked the change. Expected when Tamper Protection is on, the Windows 11 default.

Either way, 100103 must fire, because it detects the *attempt*. The one exception is when
Defender refuses to start the test, which is scored as prevented (see below). The run manifest records
`defender_tamper_protected` so the report can be read alongside the setting that was in force.

Two extra health checks run every time:

- **False positives.** If a control agent is configured, the custom rules must not fire
  on the control laptop during the run. A detection that fires everywhere isn't a detection.
- **Clock skew.** Each alert's endpoint event time is compared with the manager's
  timestamp. More than 60 seconds raises a warning, because clock drift once hid alerts
  in this lab.

**Prevented tests.** Tests 5 to 9 have a second acceptable outcome, `PREVENTED`: the atomic
couldn't start, Defender logged the matching technique during that test (rule 100110,
100109, 100111, 100115 or 100120), and a 100107 alert with the same Detection ID confirms it was stopped. Prevented tests
are counted separately from passes, and the report labels their detection rule
`not exercised (prevented)`. `(missing)` is kept for a rule that stayed silent when the attack did run.

A test passes only when every expected rule for it fired at least once inside that
test's time window (start minus 60 s to end plus 120 s by default). Those windows
overlap, so each alert is credited to the test that was running at the endpoint's own event time. The script exits
with 0 when every test passed or was prevented, 1 for any failure, 2 for a setup problem, so it can run on a schedule.

## Running it

### 1. Confirm the golden dataset matches what you ran

Open `expected_detections.json` and compare each `atomic_test_name` and `rule_id` with
`attack-simulations/results.md`. The built-in rule IDs
(60109, 60111, 60228, 92302) are confirmed on this lab's Wazuh 4.14.9 server. If your results show a different rule ID, change it here.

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

**Lab baseline.** The victim runs Microsoft Defender with Tamper Protection and real-time
protection on. The control laptop keeps Norton as a typical home-PC baseline, so Defender
isn't active there and none of the rules built on Defender's log (100104 to 100111, 100113 to 100115, 100120) can fire
on it. The false-positive check is therefore only meaningful for 100100 to 100103, 100112 and 100116 to 100119.

**For a full 9/9 run,** temporarily turn off Tamper Protection and real-time protection
on the victim (Windows Security > Virus & threat protection > Manage settings), then turn
both back on afterward. With them on, Defender blocks tests 5 and 6
(`T1059.001-offensive-cmdlets` and `T1003.001-lsass-comsvcs`) before they start, so 100101
and 100102 have nothing to detect; those two should score `PREVENTED`, and 100105 fires if Tamper
Protection blocks the change in test 7. Defender sometimes refuses to start test 7 too, and then
it scores `PREVENTED` as well. With them off, expect 100104 and 100105 to show as
"not seen", because there is no change to log or block. That doesn't affect the score.

**The exclusion test.** Test 8 excludes `C:\Temp` from Defender scans for a few seconds, and its
cleanup removes the exclusion. Tamper Protection doesn't stop this on a home PC, because
Microsoft only protects exclusions on devices managed by Intune or Configuration Manager. If
`C:\Temp` is already excluded on the victim, the test changes nothing and cleanup deletes your
own exclusion, so check first with `Get-MpPreference | Select-Object Exclusion*`. The script
warns if the test leaves an exclusion behind.

**The policy test.** Test 9 sets `DisableAntiSpyware` to 1 under Defender's policy key. Its cleanup
sets the value to 0 but leaves it in the registry, so `run_atomics.ps1` deletes it afterward if it
wasn't there before, and warns if any Defender policy value is left changed. Keep Tamper Protection
on for this test, and don't restart the laptop between the test and its cleanup. The registry write
goes through even with Tamper Protection on, so 100118 must fire. 100105 shows that Tamper
Protection blocked the change.

To rerun one test: `.\run_atomics.ps1 -ExpectedHost <VICTIM_HOSTNAME> -Only T1059.001-encoded-powershell`

**The Defender test.** It runs `Set-MpPreference` to turn off real-time, behavior, script
and block-at-first-seen protection, and its cleanup turns all four back on. The script
prints Defender's state before the test and after cleanup, and warns if real-time
protection is still off. In 2026 ATT&CK renumbered this technique to T1685, and newer
Atomic Red Team copies moved the test there, so the script looks in both
`atomics\T1562.001` and `atomics\T1685` and uses whichever has it. The outcome rules
need Microsoft Defender running, with no third-party antivirus; check with
`Get-MpComputerStatus`. If another antivirus is installed, Defender may be in passive mode
or not running at all (Norton left it "Not running" in this lab) and the command may error.
100103 still fires, because PowerShell logs the script block before it runs.

### 3. Copy the manifest

Copy `runs\run-<id>.json` to the `regression/runs/` folder on the machine where you run
`check_detections.py`. It contains the victim's hostname, so keep it in `runs/`, which is
git-ignored. A copy anywhere else in the repo could be committed by accident.

### 4. On the control laptop or Mac Mini

```bash
cd home-siem-lab/regression
cp .env.example .env          # then edit .env with your real values
python3 check_detections.py --manifest runs/run-<id>.json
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
| Every test fails | Agent disconnected, wrong `WAZUH_VICTIM_AGENT`, or the Wazuh VM clock drifted (`chronyc tracking`) |
| Only Sysmon-based tests fail (92302, 100100, 100102) | Sysmon stopped or its config was replaced |
| Only 60109/60111/60228 fail | Windows audit policy changed (`auditpol /get /category:*`) |
| 100101 and 100102 both fail, and the manifest shows "Access is denied" for those tests | Defender blocked the tests before they started, so there was nothing to detect. See the 9/9 note in [step 2](#2-on-the-victim-laptop-elevated-powershell) |
| Only 100101 fails | PowerShell script block logging is off |
| 100101 and 100103 both fail | Script block logging is off, or the agent stopped collecting `Microsoft-Windows-PowerShell/Operational` |
| 100103 passes but 100104 and 100105 are both "not seen" | The agent isn't collecting `Microsoft-Windows-Windows Defender/Operational`, real-time protection was already off before the test, or Defender is passive or not running because another antivirus is active (`Get-MpComputerStatus`, look at `AMRunningMode` and `RealTimeProtectionEnabled`) |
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
sudo tail -n 400 /var/ossec/logs/alerts/alerts.log | grep -E "Rule: (10010[3-9]|10011[0-9]|100120|62154|92027) "
```

The replayed alerts carry the manager's own agent (ID 000), so they never count toward a
regression run. To replay a real event, open it in Event Viewer, Details tab, XML View,
copy the XML into a file, and pass that file to the script.

Expected results (tested on Wazuh 4.14.9; the detection 4 samples also on 4.9.2):

| Sample | Expected rule |
|--------|---------------|
| `4104_set_mppreference_disable.xml` | 100103 |
| `4104_cleanup_reenable.xml` | no alert (setting values back to 0 must not fire) |
| `defender_5001_rtp_disabled.xml` | 100104 |
| `defender_5013_tamper_blocked.xml` | 100105 |
| `defender_1116_detected.xml` | 100106 |
| `defender_1116_lsass_dump.xml` | 100109 |
| `defender_1116_offensive_cmdlets.xml` | 100110 |
| `defender_1116_tamper.xml` | 100111 |
| `defender_1117_blocked.xml` and all three `defender_1117_*_removed.xml` | 100107 |
| `defender_1117_allowed.xml`, `defender_1117_action_error.xml`, `defender_1118_action_failed.xml` | 100108 |
| `4104_add_exclusion.xml` | 100112 |
| `4104_remove_exclusion.xml` | no alert (removing an exclusion makes the host safer) |
| `defender_5007_exclusion_added.xml` | 100113 |
| `defender_5007_exclusion_removed.xml` | 100114 |
| `defender_5007_other_change.xml` | 62154 (built-in): other Defender setting changes must not fire 100113 |
| `defender_1116_exclusion.xml` | 100115 |
| `4104_policy_disable.xml` | 100116 |
| `4104_policy_cleanup.xml` | no alert (setting the value back to 0 must not fire) |
| `sysmon13_policy_disable.xml` | 100118 |
| `sysmon13_policy_cloud_off.xml` | 100119 |
| `sysmon13_policy_cleanup.xml`, `sysmon12_policy_deleted.xml` | 100117 |
| `sysmon13_nonpolicy_disable.xml` | no alert: Defender's own settings key, not the policy key |
| `defender_1116_policy.xml` | 100120 |
| `sysmon1_add_exclusion_powershell_parent.xml` | 92027 (built-in), which doesn't mention Defender. This is the gap 100112 closes |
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

**Lesson learned.** Check `chronyc tracking` on the Wazuh VM after every checkpoint
restore. The incident showed why the clock-skew check matters: a SIEM with a wrong clock
fails silently. Here the skew check had nothing to measure, because no alerts landed in
the run window, and that empty query window is what exposed the drift.

**See also:** [2026-12-20 (later): clock drifted again after a Hyper-V pause](#2026-12-20-later-clock-drifted-again-after-a-hyper-v-pause)

### 2026-12-20 (later): clock drifted again after a Hyper-V pause

**Symptom.** All 8 required rule checks timed out for run `20261220-222135`, even though
the alerts were visible in the dashboard.

**Root cause.** The Wazuh VM's clock was about 15 minutes slow during the run and about 22
minutes slow when checked half an hour later. The most likely cause is Hyper-V pausing or
saving the VM, more than once, because the gap grew even while chrony was correcting it. By
default chrony only steps the clock right after startup, so it was closing the gap slowly.

**Fix.** Ran `sudo chronyc makestep`, then added `makestep 1 -1` in
`/etc/chrony/conf.d/lab-step.conf` so chrony steps the clock any time it's off by more than
1 second. Rescoring the same run with `--pre-slack 1500` widened the search window enough to
find the mis-stamped alerts, so the attacks didn't have to be repeated: 6 of 8 rules, with
the report recording the 897 s clock skew.

**A second problem behind the first.** Run `20261220-230122`, made after the clock fix,
also scored 5/7 tests and 6/8 rules, this time with under 1 s of skew. The missing two, 100101 and 100102, had nothing to detect: tests 5 and 6 failed to start with
"Access is denied". Norton had just been removed from the victim, so Microsoft Defender was
active and blocked both tests before they launched. This was prevention working, not a
detection failing. In both runs 100103 caught the attempt to disable Defender and 100105
confirmed that Tamper Protection blocked it. For the next run, Tamper Protection and
real-time protection were turned off temporarily, then turned back on.

**Verification.** Run `20261221-184238` scored 7/7 tests and 8/8 rules, with a clean
false-positive check and a maximum clock skew of 1 s.

**Lesson learned.** The first fix covered checkpoint restores but not pauses. Check the
SIEM clock before every regression run, and read each test's `status` in the manifest
before blaming a rule.

**Follow-up.** Detection 5 (rules 100106 to 100111) now alerts on Defender Events 1116 (threat
detected) and 1117 (action taken), so the SIEM records the block and the suite can tell
"prevented" from "missed". Run `20261221-222135`, with Defender fully on, scored PASS: 4 of 7
tests passed and 3 were prevented (tests 5, 6 and 7), each matched to its own Defender
detection, with no false positives and under 2 s of clock skew. See
[detections/defender-threat-blocked.md](../detections/defender-threat-blocked.md). Run
`20261231-222036` repeated this with test 8 added: 5 of 8 passed and the same 3 were prevented.

### 2027-01-02: an alert was credited to the wrong test

**Symptom.** In the first report for run `20270102-175838`, test 7 was marked as prevented before it
started, yet it also showed three 100105 alerts (Tamper Protection blocked a change).

**Root cause.** The first of those alerts came from an event at 18:02:50, more than a minute after
test 7 ended and while test 9 was running. `check_detections.py` searches up to 120 seconds past the
end of each test to allow for late alerts, so test 7's window reached into test 9.

**Fix.** The script still searches the wider window, but credits each alert by the endpoint's own
event time: a test owns the time from its start until the next test starts. 100105 and 100104 were
also added to test 9 as optional outcome rules. No pass or fail result was affected, because no two
tests shared a required rule.

**Lesson learned.** Read a passing report too. The score was right, but the evidence was filed under
the wrong attack.
