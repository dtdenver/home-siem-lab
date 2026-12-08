# Wazuh DQL Queries

The Dashboard Query Language (DQL) searches used in **Threat Hunting → Events** to locate
the evidence for each technique. Replace `victim-laptop` with your own agent name.

> Tip: set the time picker to **Last 24 hours** (or wider). If the Wazuh VM's clock has
> drifted, recent alerts can be timestamped in the past and a narrow window will miss them.

## Encoded PowerShell (T1027 / T1059.001)

```
agent.name:"victim-laptop" and data.win.system.channel:"Microsoft-Windows-Sysmon/Operational"
agent.name:"victim-laptop" and data.win.eventdata.commandLine:*Enc*
agent.name:"victim-laptop" and rule.groups:sysmon
rule.id:100100 or rule.id:92057
```

## Failed logons (brute-force test)

```
agent.name:"victim-laptop" and data.win.system.eventID:4625
```

## Create local account (T1136.001)

```
agent.name:"victim-laptop" and data.win.system.eventID:4720
```

## Scheduled task (T1053.005)

```
agent.name:"victim-laptop" and (data.win.system.eventID:4698 or data.win.eventdata.image:*schtasks.exe)
```

## Registry Run key (T1547.001)

```
agent.name:"victim-laptop" and data.win.system.eventID:13
```

## PowerShell script block logging (T1059.001)

```
agent.name:"victim-laptop" and data.win.system.channel:"Microsoft-Windows-PowerShell/Operational"
agent.name:"victim-laptop" and data.win.system.eventID:4104
```

## LSASS access (T1003.001)

```
agent.name:"victim-laptop" and data.win.system.eventID:10 and data.win.eventdata.targetImage:*lsass.exe
```

## LSASS dump via comsvcs (T1003.001)

```
agent.name:"victim-laptop" and data.win.eventdata.image:*rundll32.exe and data.win.eventdata.commandLine:*MiniDump*
rule.id:100102
```
