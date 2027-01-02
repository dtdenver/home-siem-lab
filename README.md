# Home SIEM Lab — Detection Engineering with Wazuh, Sysmon, Atomic Red Team, and a Local LLM

A home security lab built on spare hardware: two Windows 11 laptops send logs to a
Wazuh SIEM running in a VM, I simulate real attacker techniques with Atomic Red Team,
write my own detection rules to close gaps the default ruleset misses, and a local
Ollama model on a Mac Mini triages the alerts — with no data ever leaving the network.

![Architecture](docs/architecture.png)

## What this demonstrates

- **SIEM deployment and operation** — Wazuh server, indexer, and dashboard on Ubuntu;
  agents and Sysmon on Windows endpoints.
- **Detection engineering** — seven custom detections (21 Wazuh rules), each written to close
  a specific gap in the built-in ruleset, tested against live attack simulations, and
  mapped to MITRE ATT&CK where the alert shows a technique.
- **Adversary emulation** — nine attack simulations run with Atomic Red Team, evidence located in
  the SIEM for each.
- **Applied AI, done responsibly** — a Python triage tool that sends alerts to a *local*
  LLM (Ollama) for assessment, so sensitive logs never go to a cloud service. The write-up
  is honest about where the model got things wrong.
- **Real troubleshooting** — VM clock drift hiding alerts, antivirus blocking tooling,
  Windows LSASS protection defeating a credential dump, and a false-positive storm from a
  single benign install. All documented, because that is the actual job.
- **Detection regression testing** — an automated suite that reruns the attacks, checks that
  the detections still fire, and separates "the detection missed it" from "the attack was
  prevented".

## The seven custom detections

| Rule | Detects | Log source | Gap it closes | ATT&CK |
|------|---------|-----------|---------------|--------|
| **100100** | PowerShell run with `-EncodedCommand` / `-enc` / `-e` | Sysmon Event 1 | Built-in rule 92057 only fires when the parent is `powershell.exe`; this catches other parents such as `cmd.exe` | T1059.001, T1027 |
| **100101** | Script blocks containing offensive-tool cmdlet names (`Invoke-Mimikatz`, `Get-GPPPassword`, …) | PowerShell Event 4104 | No built-in rule alerted on these names at all | T1059.001 |
| **100102** | LSASS dump via `comsvcs.dll MiniDump` | Sysmon Event 1 (command line) | Detects the attack by its command line, so it fires even when the dump itself is blocked | T1003.001 |
| **100103** to **100105** | Defender switched off with `Set-MpPreference` (attempt), real-time protection off (5001), Tamper Protection block (5013) | PowerShell Event 4104, Defender Events 5001 and 5013 | Built-in 92007 to 92015 read only the Sysmon command line, and a PowerShell parent makes the event match 92027 instead; 4104 sees the attempt however PowerShell was launched, even when Tamper Protection blocks it | T1562.001 (T1685) |
| **100106** to **100111** | Threats Defender blocked, by name and technique (100106, 100109 to 100111), and whether each was stopped (100107) or not confirmed stopped (100108) | Defender Events 1116 to 1119 | The built-in rule gives the same level 3 alert whether a threat was quarantined or allowed, and doesn't name it | T1003.001, T1059.001, T1562.001 |
| **100112** to **100115** | A Defender exclusion that hides a folder from scans: the command (100112), the change itself (100113), its removal (100114), and the command flagged by Defender (100115) | PowerShell Event 4104, Defender Events 5007 and 1116 | No built-in rule alerts on the script, and the built-in rule for Event 5007 gives every Defender setting change the same level 5 alert without saying what changed | T1562.001 (T1685) |
| **100116** to **100120** | Defender turned off through its policy registry values, such as `DisableAntiSpyware`: the script (100116), the write itself (100118, or 100119 for cloud protection), its reversal (100117), and the attempt flagged by Defender (100120) | PowerShell Event 4104, Sysmon Events 12 and 13, Defender Event 1116 | The SwiftOnSecurity config already logs this registry change, but no built-in rule alerts on it | T1562.001 (T1685), T1112 |


Write-ups for 100100 to 100102 and 100106 to 100111 are in [`detections/`](detections/). The
write-up for 100103 to 100105 is in
[`detections/T1562.001-defender-tamper.md`](detections/T1562.001-defender-tamper.md), the one
for 100112 to 100115 is in
[`detections/T1562.001-defender-exclusion.md`](detections/T1562.001-defender-exclusion.md), and the one
for 100116 to 100120 is in
[`detections/T1562.001-defender-policy.md`](detections/T1562.001-defender-policy.md). The rules
themselves are in [`rules/`](rules/).

100104, 100106, 100108, 100115, 100119 and 100120 have only fired on sample events so far: no live
run has turned Defender off mid-test, triggered a threat outside the mapped commands, let a threat
through, turned off cloud protection by policy, or had Defender flag the exclusion or policy command.

## Detection regression testing

Detections can silently break when rules, agents, or Sysmon configs change.
[`regression/`](regression/) reruns all nine Atomic tests,
then queries the Wazuh indexer to confirm each expected rule fired during
its test window. It prints a pass/fail score, writes a Markdown report, and
exits non-zero on failure, so it can run on a schedule. It also checks that
the custom rules stay silent on a clean control machine (no false positives)
and measures clock drift between the endpoint and the SIEM.

The same seven attacks, run with Microsoft Defender's protections off and then on
(December 21, 2026), and again with the exclusion test added as an eighth (December 31, 2026)
and the policy test as a ninth (January 2, 2027):

| Defender on the victim | Detected | Prevented and logged | Missed | False positives | Report |
|---|---|---|---|---|---|
| Real-time and Tamper Protection off | 7 | 0 | 0 | 0 | [20261221-184238](regression/reports/regression-20261221-184238.md) |
| Real-time and Tamper Protection on | 4 | 3 | 0 | 0 | [20261221-222135](regression/reports/regression-20261221-222135.md) |
| Real-time and Tamper Protection on, eight tests | 5 | 3 | 0 | 0 | [20261231-222036](regression/reports/regression-20261231-222036.md) |
| Real-time and Tamper Protection on, nine tests | 6 | 3 | 0 | 0 | [20270102-175838](regression/reports/regression-20270102-175838.md) |

A test only counts as prevented when Defender's own log shows it detected that technique
during that test and stopped it.

## Attack simulations

Nine attack simulations were run on an isolated victim laptop. Three were caught by Wazuh's
built-in rules; six exposed gaps that became custom rules above. Full results for the first six,
including the LSASS test the operating system blocked, are in
[`attack-simulations/results.md`](attack-simulations/results.md).

| Technique | Result |
|-----------|--------|
| T1136.001 — create local account | Caught by built-in rules (Event 4720 / 4726) |
| T1053.005 — scheduled task | Caught by built-in rules (Event 4698 / schtasks) |
| T1547.001 — Run-key persistence | Caught by built-in rules (Sysmon Event 13) |
| T1059.001 — encoded PowerShell | **Custom rule 100100** |
| T1059.001 — offensive cmdlet names | **Custom rule 100101**; **100110** when Defender blocks it before launch |
| T1003.001 — LSASS dump (comsvcs) | **Custom rule 100102**; dump also blocked by Windows RunAsPPL. **100109** when Defender blocks it before launch |
| T1562.001 / T1685 — turn off Microsoft Defender | **Custom rules 100103 and 100105**; **100111** when Defender blocks it before launch |
| T1562.001 / T1685 — add a Defender exclusion | **Custom rules 100112 and 100113**; Defender and Tamper Protection let it through |
| T1562.001 / T1685, T1112 — turn off Defender by policy registry value | **Custom rules 100116 and 100118**; the value was written, but Tamper Protection logged a block (100105) and Defender stayed on |

## AI triage

[`triage/triage.py`](triage/triage.py) queries the Wazuh indexer for high-severity
alerts, de-duplicates them, sends each to a local Ollama model, and writes a dated
Markdown report. Everything runs on the home network; the logs never reach a third party.

What the triage runs taught me, documented honestly:

- **Alert fatigue is real and measurable.** A single benign action — installing the
  Atomic Red Team framework — generated **80+ high-severity "file dropped" alerts** in one
  run. Most "critical" alerts in a default ruleset are normal software behaving normally.
- **A small local model hedges and errs.** llama3 labelled nearly everything "Suspicious,"
  gave different verdicts for identical inputs, and once missed that a command line
  literally contained the Atomic test name `T1136.001_CMD`. Useful as a first-pass
  summarizer, not as a decision-maker. Verifying AI output is part of using it.

## What I learned (the troubleshooting log)

- **Clock drift hides alerts.** The Wazuh VM's clock fell ~44 minutes behind after the
  host slept, so every alert was timestamped in the past and "Last 15 minutes" searches
  found nothing. Fixed with NTP (`timedatectl set-ntp true`).
- **Fixing it once wasn't enough.** The clock drifted twice more, after a checkpoint restore
  and most likely after Hyper-V paused the VM. The lasting fix was letting chrony step the
  clock at any time (`makestep 1 -1`). The regression README has the
  [incident write-ups](regression/README.md#incidents).
- **A failed detection test can mean the attack was prevented.** With Defender on, some
  attacks were refused before they started, so there was no process or script for the
  detection rules to see. Detection 5 reads Defender's own log to prove the block.
- **Antivirus verdicts change.** Defender let the tampering test start one day and blocked it
  the next, using a machine-learning verdict (`!ml`). The rules match the event and the
  command line, not the threat name.
- **Tamper Protection doesn't cover exclusions on an unmanaged PC.** Defender blocked three
  attacks in the same run but let a command exclude a folder from scanning. Built-in
  rule 62154 logs that only as a generic level 5 setting change; the custom rules name the folder.
- **A registry value can be set and still do nothing.** With Tamper Protection on, the
  `DisableAntiSpyware` policy value was written, but Tamper Protection logged a block and
  real-time protection never went off.
- **A passing report can still be wrong in the details.** Overlapping search windows credited one
  test's alerts to another. The regression README has the
  [write-up](regression/README.md#2027-01-02-an-alert-was-credited-to-the-wrong-test).
- **A rule can load cleanly and still miss the attack.** Wazuh stores line breaks in a script as
  the characters `\n`, which broke a word-boundary match in rule 100112. Replaying a sample
  event caught it before the rule was deployed.
- **The default Sysmon config doesn't watch LSASS.** SwiftOnSecurity's config ships with
  ProcessAccess (Event 10) disabled because it's noisy. Credential-theft visibility
  required enabling it narrowed to `lsass.exe` — which also activated a *built-in* Wazuh
  rule (92900) that had been dormant for lack of events.
- **Windows stopped the credential dump.** The `comsvcs` LSASS dump launched but produced
  no file, because LSASS runs as a Protected Process Light (`RunAsPPL=2`) on Windows 11.
  Defense-in-depth working at the OS layer — and the SIEM still recorded the attempt.
- **Endpoint AV fights your tooling.** Norton repeatedly blocked the Atomic Red Team
  download; the workaround was fetching one technique's files at a time.

Setup runbooks are in [`docs/`](docs/).

## Repository layout

```
home-siem-lab/
├── docs/                  setup runbooks, architecture diagram, screenshots
├── detections/            write-ups for the custom detections
├── regression/            regression suite, reports, sample events, incident log
├── rules/                 the custom Wazuh rules, one file per later detection
├── attack-simulations/    results, the DQL queries used, the Get-Atomic helper
├── triage/                the local-AI triage tool
└── sysmon/                notes on the Sysmon config for LSASS and Defender policy visibility
```

## Stack

Wazuh 4.14 · Ubuntu Server 24.04 (Hyper-V VM) · Sysmon + SwiftOnSecurity config ·
Windows 11 · Atomic Red Team · MITRE ATT&CK · Python · Ollama (llama3) · Mac Mini

---

*Built as a hands-on detection-engineering project. All credentials, IP addresses, and
machine identifiers shown in this repo are placeholders or have been redacted.*
