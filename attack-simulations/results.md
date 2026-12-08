# Attack Simulation Results

Six MITRE ATT&CK techniques run with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
on an isolated victim laptop (Windows 11 + Sysmon + Wazuh agent). For each test the
evidence was located in the Wazuh dashboard; the exact search queries are in
[`dql-queries.md`](dql-queries.md).

## Summary

| # | Technique | Test | Outcome | Evidence |
|---|-----------|------|---------|----------|
| 1 | T1136.001 — Create Account: Local Account | `net user /add` (test 4) | Caught by **built-in** rules | Security Event 4720 (create), 4726 (delete on cleanup) |
| 2 | T1053.005 — Scheduled Task | Scheduled Task Local (test 2) | Caught by **built-in** rules | Security Event 4698, `schtasks.exe` process creation |
| 3 | T1547.001 — Registry Run Key | Reg Key Run (test 1) | Caught by **built-in** rules | Sysmon Event 13 (registry value set) |
| 4 | T1059.001 — Encoded PowerShell | Execute base64-encoded PowerShell (T1027) | **Custom rule 100100** | Sysmon Event 1; gap: built-in 92057 only catches a `powershell.exe` parent |
| 5 | T1059.001 — Offensive cmdlet names | Invoke Known Malicious Cmdlets (test 18) | **Custom rule 100101** | PowerShell Event 4104; gap: no built-in alert on the tool names |
| 6 | T1003.001 — LSASS dump | comsvcs.dll MiniDump (test 2) | **Custom rule 100102** + OS blocked the dump | Sysmon Event 1 command line; `RunAsPPL=2` prevented the dump |

Three techniques were already covered by Wazuh's built-in ruleset. Three exposed real gaps,
which became the custom rules documented in [`../detections/`](../detections/).

## Screenshots
| # | Technique | Screenshot |
|---|-----------|------------|
| 1 | T1136.001 — Create Account: Local Account | ![4720-account-created](../docs/screenshots/4720-account-created.png) |
| 2 | T1053.005 — Scheduled Task | ![4698-scheduled-task](../docs/screenshots/4698-scheduled-task.png) |
| 3 | T1547.001 — Registry Run Key | ![13-run-key](../docs/screenshots/13-run-key.png) |
| 4 | T1059.001 — Encoded PowerShell | ![100100-encoded-powershell](../docs/screenshots/100100-encoded-powershell.png) |
| 5 | T1059.001 — Offensive cmdlet names | ![100101-offensive-cmdlets](../docs/screenshots/100101-offensive-cmdlets.png) |
| 6 | T1003.001 — LSASS dump | ![92900-lsass-access](../docs/screenshots/92900-lsass-access.png) |
| 7 | T1003.001 — LSASS dump | ![100102-lsass-comsvcs](../docs/screenshots/100102-lsass-comsvcs.png) |
| 8 | T1027 - Failed logons | ![4625-failed-logons](../docs/screenshots/4625-failed-logons.png) |

## Method

For each technique:

```powershell
Get-Atomic <ID>                                   # fetch just this technique's files
Invoke-AtomicTest <ID> -ShowDetailsBrief          # list the tests, pick a Windows one
Invoke-AtomicTest <ID> -TestNumbers <N> -GetPrereqs
Invoke-AtomicTest <ID> -TestNumbers <N>
# ... locate the evidence in Wazuh, screenshot it ...
Invoke-AtomicTest <ID> -TestNumbers <N> -Cleanup
```

`Get-Atomic` is a small helper that downloads one technique's files at a time
([`Get-Atomic.ps1`](Get-Atomic.ps1)) — needed because endpoint AV repeatedly blocked the
full Atomic Red Team download.

Two prerequisites had to be enabled on the endpoint first, both commonly missed:

- **Failed-logon auditing** (for Event 4625 and related):
  `auditpol /set /subcategory:"Logon" /success:enable /failure:enable`
- **Scheduled-task auditing** (for Event 4698):
  `auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable`

## Notable findings

### Windows blocked the LSASS dump (test 6)

The `comsvcs` dump launched but produced no file. LSASS runs as a Protected Process Light
(`RunAsPPL=2`) on this Windows 11 host, so even an elevated `rundll32.exe` could not read
its memory. The custom rule still fired on the command line — the attempt is detected even
though the technique failed. Full analysis in
[`../detections/T1003.001-lsass-comsvcs.md`](../detections/T1003.001-lsass-comsvcs.md).

### Enabling LSASS logging activated a dormant built-in rule

SwiftOnSecurity's Sysmon config ships with ProcessAccess (Event 10) monitoring disabled.
Enabling it narrowed to `lsass.exe` (see [`../sysmon/`](../sysmon/)) produced Event 10 data
for the first time — which immediately activated built-in Wazuh rule **92900**
(LSASS access, possible credential dump) that had never fired before simply because the
events didn't exist. Turning on a log source lit up both custom visibility and a built-in
detection.

### A single benign install generated 80+ "critical" alerts

Installing the Atomic Red Team framework itself wrote dozens of `.ps1` files to a temp
directory, each firing rule 92213 ("Executable file dropped in folder commonly used by
malware," level 15). One legitimate admin action produced 80+ high-severity alerts — a
concrete demonstration of why alert tuning matters and why analysts experience alert
fatigue. The triage tool's de-duplication was added specifically to collapse storms like
this.
