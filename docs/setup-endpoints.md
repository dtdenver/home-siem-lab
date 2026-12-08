# Setup: Windows Endpoints (Sysmon + Wazuh Agent)

Done on both the **victim laptop** (where attacks are run) and a **second endpoint**
(normal activity, to show alerts from more than one host). Run everything in an
**administrator** PowerShell.

> Replace `<WAZUH_SERVER_IP>` with your server's IP.

## 1. Sysmon

Install Sysmon with the SwiftOnSecurity community config:

```powershell
# Download Sysmon from Microsoft Sysinternals and SwiftOnSecurity's sysmonconfig-export.xml
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

Confirm events are flowing: **Event Viewer → Applications and Services Logs → Microsoft →
Windows → Sysmon → Operational**.

> For LSASS credential-theft visibility, this config needs one change (ProcessAccess /
> Event 10 is disabled by default). See [`../sysmon/`](../sysmon/).

## 2. Turn on PowerShell script block logging

Required for detection rule 100101 (Event 4104):

```powershell
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
```

## 3. Turn on the audit policies default Windows leaves off

```powershell
# Failed logons (Event 4625) and account management (4720/4726)
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
# Scheduled-task creation (Event 4698)
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

These were a recurring theme: several techniques produced no evidence until the matching
audit subcategory was enabled. Windows does not log everything by default.

## 4. Install the Wazuh agent

Use **Deploy new agent** in the dashboard (Windows → MSI), which generates a command like:

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-<ver>.msi -OutFile $env:tmp\wazuh-agent; `
  msiexec.exe /i $env:tmp\wazuh-agent /q WAZUH_MANAGER='<WAZUH_SERVER_IP>' WAZUH_AGENT_NAME='victim-laptop'
NET START Wazuh
```

Give each host a distinct `WAZUH_AGENT_NAME` so alerts are readable. The agents page should
show each as **Active** within a minute or two. (If a VPN is active on the endpoint, allow
local-network access or disconnect it so the agent can reach the server.)

## 5. Tell the agent to forward Sysmon and PowerShell logs

Edit `C:\Program Files (x86)\ossec-agent\ossec.conf` and add, after the existing
`<localfile>` blocks:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the agent. If the service hangs on restart (it sometimes does), force it:

```powershell
Stop-Process -Name wazuh-agent -Force
Start-Service -Name WazuhSvc
Get-Service -Name WazuhSvc        # expect Running
```

## 6. Confirm end to end

In **Threat Hunting**, with a wide time range:

```
agent.name:"victim-laptop" and data.win.system.channel:"Microsoft-Windows-Sysmon/Operational"
```

Sysmon alerts appearing here means the pipeline works end to end, and you're ready to run
the attack simulations.
