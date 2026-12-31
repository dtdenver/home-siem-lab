# Detection 5: Microsoft Defender detected a threat, and whether it was stopped (rules 100106 to 100111)

**Log source:** Microsoft Defender Operational Events 1116 (threat detected), 1117 (action
taken), 1118 and 1119 (action failed).

**ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory (100109), T1059.001 PowerShell
(100110) and T1562.001 Impair Defenses: Disable or Modify Tools (100111; T1685 in current
ATT&CK). The other three rules carry no tag, because an antivirus verdict by itself isn't a technique.
When Defender blocks a process launch, it logs the full command line, and that is
what shows the technique.

| Rule | Level | Fires when | Tells you |
|------|-------|-----------|-----------|
| **100106** | 12 | Event 1116 | Defender **found** a threat, by name |
| **100109** | 13 | Event 1116 whose blocked command line is a comsvcs.dll MiniDump | Someone tried to **dump LSASS** (the blocked twin of 100102) |
| **100110** | 12 | Event 1116 whose blocked command line holds offensive-tool cmdlets | Someone tried **offensive PowerShell** (the blocked twin of 100101) |
| **100111** | 12 | Event 1116 whose blocked command line turns off Defender protections with `Set-MpPreference` | Someone tried to **blind the antivirus** (the blocked twin of 100103) |
| **100107** | 10 | Event 1117, action Block, Quarantine, Remove or Clean, with no error | The threat **was stopped** |
| **100108** | 14 | Event 1117 with any other action or an error, or Event 1118 or 1119 | **Nothing confirms it was stopped.** Look at this first |

## The gap this closes

When Defender refuses to start a process, Sysmon Event 1 and PowerShell Event 4104 never
happen, so 100101, 100102 and 100103 have nothing to match. Defender's own log is the evidence.

Wazuh has built-in rules for these events (62123 and 62124), with two weaknesses:

1. **Blocked and allowed look the same.** 62124 is level 3 for every Event 1117.
2. **The alert doesn't name the threat.** The built-in descriptions use fields such as
   `severityName`, but Wazuh's Windows decoder only lowercases the first letter and keeps the
   space (`severity Name`), so those parts are blank.

## Design choice: unsafe until proven stopped

Every action result starts at 100108, level 14. Only a known-good action with error code 0
drops to 100107. A new or unexpected action name stays loud.

## Unit test on Wazuh 4.14.9

Sample events replayed through the manager's real Windows decoder, before and after adding
the rules:

| Sample | Built-in rule only | With detection 5 |
|--------|--------------------|------------------|
| 1116, detected | 62123, level 12, threat not named | **100106**, level 12, threat named |
| 1116, LSASS dump command line | 62123, level 12, threat not named | **100109**, level 13, T1003.001 |
| 1116, offensive cmdlets | 62123, level 12, threat not named | **100110**, level 12, T1059.001 |
| 1116, `Set-MpPreference` command line | 62123, level 12, threat not named | **100111**, level 12, T1562.001 |
| 1117, Remove, for each of those three | 62124, level 3 | **100107**, level 10 |
| 1117, Quarantine, no error | 62124, level 3 | **100107**, level 10 |
| 1117, Allow | 62124, level 3 | **100108**, level 14 |
| 1117, Remove with an error | 62124, level 3 | **100108**, level 14 |
| 1118, action failed | 62125, level 8 | **100108**, level 14 |

The LSASS, cmdlet and `Set-MpPreference` samples use the threat names, actions and command
lines Defender really logged on the victim laptop on 2026-12-20 and 2026-12-21 (cmdlet list
shortened). The rest are synthetic. All
use placeholder host and user names.

## What Defender logged in the lab

| Atomic | Threat name | Action | Detected to actioned |
|--------|-------------|--------|----------------------|
| T1059.001 offensive cmdlets | Trojan:PowerShell/Mimikatz.A | Remove, no error | 21 to 23 s |
| T1003.001 LSASS dump | Trojan:Win32/RundllLolBin.AF | Remove, no error | 22 to 27 s |
| T1562.001 Defender tampering | Trojan:Win32/Commando.C!ml | Remove, no error | 19 s |

The first two were caught in every run with Defender fully on. The tampering atomic was not:
on 2026-12-20 it started, and Tamper Protection blocked the change (100103 and 100105 fired).
On 2026-12-21 Defender refused to start it at all. The `!ml` suffix marks a machine-learning
verdict, which can change as Defender updates. Covering both outcomes keeps the detection
working either way. The process never starts, so the delay is only
Defender's record-keeping, not time the attack was running.

## Regression suite

Tests 5, 6 and 7 can now end as **PREVENTED**. That needs all three: the atomic couldn't start,
Defender logged the matching technique (100110, 100109 or 100111) during that test, and a 100107 alert with the same Detection ID
shows it was stopped. A prevented test is counted separately from a pass, because its
detection rule wasn't exercised.

## Live result

Run `20261221-222135`, with Tamper Protection and real-time protection on: **PASS**, 4 of 7
tests passed and 3 prevented.

| Test | Prevented by | Rules |
|------|--------------|-------|
| T1059.001 offensive cmdlets | Trojan:PowerShell/Mimikatz.A | 100110, 100107 |
| T1003.001 LSASS dump | Trojan:Win32/RundllLolBin.AF | 100109, 100107 |
| T1562.001 Defender tampering | Trojan:Win32/Commando.C!ml | 100111, 100107 |

## Known limits

- Third-party antivirus replaces Defender, so none of these rules can fire on such a host.
- Files in an excluded folder are never scanned, so they produce none of these events. Adding the exclusion does leave a trace: see [detection 6](T1562.001-defender-exclusion.md).
- Real malware on a user's machine fires these rules too. That's intended, not a false positive.
- Defender can write several events for one threat. Group them by Detection ID.
