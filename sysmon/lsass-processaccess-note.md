# Enabling LSASS ProcessAccess Monitoring (Sysmon Event 10)

## The problem

The SwiftOnSecurity Sysmon config — the community standard this lab uses — ships with
**ProcessAccess monitoring (Event 10) effectively disabled**. The section is present but its
include list is empty, and the config says so explicitly:

```xml
<ProcessAccess onmatch="include">
  <!--NOTE: Using "include" with no rules means nothing in this section will be logged-->
</ProcessAccess>
```

It's left off because, wide open, Event 10 is extremely noisy — legitimate Windows
processes access each other's memory constantly. The side effect is that **LSASS access,
the core signal for credential theft, is not logged at all** by default.

This was discovered during the T1003.001 test: the LSASS dump ran, but a search for
`data.win.system.eventID:10 and data.win.eventdata.targetImage:*lsass.exe` returned nothing,
and `Get-WinEvent` confirmed zero Event 10 of any kind on the host.

## The change

Narrow the ProcessAccess include to LSASS only — high-value signal, manageable noise:

```xml
<ProcessAccess onmatch="include">
  <TargetImage condition="image">lsass.exe</TargetImage>
</ProcessAccess>
```

Reload the config (no reinstall needed):

```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -c sysmonconfig-export.xml
```

## The result

Event 10 began recording access to LSASS. Two consequences worth noting:

1. **It is still noisy even narrowed to LSASS.** Benign `svchost.exe` access to LSASS with
   `GrantedAccess: 0x101000` appears constantly. Distinguishing a dump from background noise
   means looking at the *granted-access mask* and the *source process*, not just the target.
2. **It activated a dormant built-in Wazuh rule.** Rule **92900** ("Lsass process was
   accessed … possible credential dump") had never fired — not because it was misconfigured,
   but because the Event 10 data it depends on didn't exist. Turning on the log source lit it
   up immediately.

## Lesson

A SIEM is only as good as the telemetry it's fed. The most important thing to detect here —
credential theft from LSASS — was invisible until a log source that ships *disabled* was
deliberately enabled. Auditing what your endpoints actually log, versus what you assume they
log, is a real part of detection engineering.

## Possible refinement

Matching all LSASS access is broad. A more precise configuration filters on the
high-access `GrantedAccess` masks used for memory reading (e.g. `0x1010`, `0x1410`,
`0x143a`, `0x1fffff`) while excluding the low-access `0x1000`/`0x101000` queries that normal
Windows processes make. That trades a little coverage for far less noise.
