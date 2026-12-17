# Home SIEM Lab — Detection Engineering with Wazuh, Sysmon, Atomic Red Team, and a Local LLM

A home security lab built on spare hardware: two Windows 11 laptops send logs to a
Wazuh SIEM running in a VM, I simulate real attacker techniques with Atomic Red Team,
write my own detection rules to close gaps the default ruleset misses, and a local
Ollama model on a Mac Mini triages the alerts — with no data ever leaving the network.

![Architecture](docs/architecture.png)

## What this demonstrates

- **SIEM deployment and operation** — Wazuh server, indexer, and dashboard on Ubuntu;
  agents and Sysmon on Windows endpoints.
- **Detection engineering** — three custom Wazuh rules, each written to close a specific
  gap in the built-in ruleset, every one tested against a live attack simulation and
  mapped to MITRE ATT&CK.
- **Adversary emulation** — six techniques run with Atomic Red Team, evidence located in
  the SIEM for each.
- **Applied AI, done responsibly** — a Python triage tool that sends alerts to a *local*
  LLM (Ollama) for assessment, so sensitive logs never go to a cloud service. The write-up
  is honest about where the model got things wrong.
- **Real troubleshooting** — VM clock drift hiding alerts, antivirus blocking tooling,
  Windows LSASS protection defeating a credential dump, and a false-positive storm from a
  single benign install. All documented, because that is the actual job.
- **Detection Regression testing** — an automated regression suite that proves every
  rule still fires, not just that it fired once.

## The three custom detections

| Rule | Detects | Log source | Gap it closes | ATT&CK |
|------|---------|-----------|---------------|--------|
| **100100** | PowerShell run with `-EncodedCommand` / `-enc` / `-e` | Sysmon Event 1 | Built-in rule 92057 only fires when the parent is `powershell.exe`; this catches other parents such as `cmd.exe` | T1059.001, T1027 |
| **100101** | Script blocks containing offensive-tool cmdlet names (`Invoke-Mimikatz`, `Get-GPPPassword`, …) | PowerShell Event 4104 | No built-in rule alerted on these names at all | T1059.001 |
| **100102** | LSASS dump via `comsvcs.dll MiniDump` | Sysmon Event 1 (command line) | Detects the attack by its command line, so it fires even when the dump itself is blocked | T1003.001 |

Full write-ups are in [`detections/`](detections/). The rules themselves are in
[`rules/local_rules.xml`](rules/local_rules.xml).

## Detection regression testing

Detections can silently break when rules, agents, or Sysmon configs change.
[`regression/`](regression/) reruns all six Atomic tests,
then queries the Wazuh indexer to confirm each expected rule fired during
its test window. It prints a pass/fail score, writes a Markdown report, and
exits non-zero on failure, so it can run on a schedule. It also checks that
the custom rules stay silent on a clean control machine (no false positives)
and measures clock drift between the endpoint and the SIEM.
Latest run (Dec 2026): 6/6 tests passed, 7/7 rules fired, 0 false positives.
[`regression/reports`](regression/reports/regression-20261216-231235.md)

## Attack simulations

Six techniques were run on an isolated victim laptop. Three were caught by Wazuh's
built-in rules; three exposed gaps that became the custom rules above. Full results,
including the LSASS test the operating system blocked, are in
[`attack-simulations/results.md`](attack-simulations/results.md).

| Technique | Result |
|-----------|--------|
| T1136.001 — create local account | Caught by built-in rules (Event 4720 / 4726) |
| T1053.005 — scheduled task | Caught by built-in rules (Event 4698 / schtasks) |
| T1547.001 — Run-key persistence | Caught by built-in rules (Sysmon Event 13) |
| T1059.001 — encoded PowerShell | **Custom rule 100100** |
| T1059.001 — offensive cmdlet names | **Custom rule 100101** |
| T1003.001 — LSASS dump (comsvcs) | **Custom rule 100102**; dump also blocked by Windows RunAsPPL |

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
├── detections/            one write-up per custom rule
├── regression/            regression testing
├── rules/                 local_rules.xml (the three custom rules)
├── attack-simulations/    results, the DQL queries used, the Get-Atomic helper
├── triage/                the local-AI triage tool
└── sysmon/                notes on the Sysmon config change for LSASS visibility
```

## Stack

Wazuh 4.x · Ubuntu Server 24.04 (Hyper-V VM) · Sysmon + SwiftOnSecurity config ·
Windows 11 · Atomic Red Team · MITRE ATT&CK · Python · Ollama (llama3) · Mac Mini

---

*Built as a hands-on detection-engineering project. All credentials, IP addresses, and
machine identifiers shown in this repo are placeholders or have been redacted.*
