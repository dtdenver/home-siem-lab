# Logging every Defender policy change (Sysmon Events 12 and 13)

## What the stock config already logs

Detection 7 reads Sysmon registry events. The SwiftOnSecurity config logs a registry change only if
it matches an include line, and its Defender lines cover these value names anywhere in the registry:

- `DisableAntiSpyware`
- `DisableAntiVirus`
- `DisableRealtimeMonitoring`
- `SpynetReporting`
- `SubmitSamplesConsent`

That is enough for regression test 9, so a laptop running the current stock config needs no Sysmon
change. An older or edited config may lack these lines. Step 4 of
[`regression/DEPLOY_detection7.md`](../regression/DEPLOY_detection7.md) has a direct test.

## If the value isn't logged

Open the `sysmonconfig-export.xml` that Sysmon was installed with and search for
`DisableAntiSpyware`. If the line is there, the file may not be the config that is loaded: reload it
with the commands below. If it isn't, add this inside `<RegistryEvent onmatch="include">` first:

```xml
<TargetObject name="T1562,Tamper-Defender" condition="end with">\DisableAntiSpyware</TargetObject>
```

## The blind spot

Defender's policy key has more off switches, such as `DisableBehaviorMonitoring`,
`DisableIOAVProtection`, `DisableScriptScanning` and `DisableBlockAtFirstSeen`. The stock config
doesn't log those, so rule 100118 can't see them. Rule 100116 still sees a PowerShell script that
sets them, but not `reg.exe` run from a command prompt.

## The optional change

In `sysmonconfig-export.xml`, find the `Tamper-Defender` lines inside
`<RegistryEvent onmatch="include">` and add this line next to them:

```xml
<TargetObject name="T1562,Tamper-Defender" condition="begin with">HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\</TargetObject>
```

Then reload the config from an elevated PowerShell:

```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -c sysmonconfig-export.xml
```

Few programs should write to this key on an unmanaged PC. On a company PC, expect a burst when
Group Policy refreshes.

This line has not been tested in the lab yet.
