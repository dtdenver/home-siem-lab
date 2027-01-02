# Deploy detection 7

Placeholders in angle brackets are yours to fill in. Keep the real values out of the repo.

## 1. Copy to the Wazuh VM (PowerShell, from the `home-siem-lab` folder)

    scp rules\defender_policy_rules.xml regression\replay_windows_event.py <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/
    scp -r regression\samples <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/samples-d7

## 2. Add the rules (Wazuh VM)

    chronyc tracking | grep "System time"
    R=/var/ossec/etc/rules/local_rules.xml
    sudo test -f $R.bak-d7 || sudo cp -p $R $R.bak-d7
    sudo cp -p $R.bak-d7 $R
    sudo bash -c "cat /tmp/defender_policy_rules.xml >> $R"
    sudo grep -cE 'rule id="(1001[01][0-9]|100120)"' $R
    sudo /var/ossec/bin/wazuh-analysisd -t

The clock should be well under 1 second off. The count should be 21, and `-t` should print no
ERROR. If all three are right:

    sudo systemctl restart wazuh-manager

Otherwise put the backup back: `sudo cp -p $R.bak-d7 $R`.

## 3. Unit-test with sample events (Wazuh VM)

    cd /tmp
    sudo /var/ossec/framework/python/bin/python3 replay_windows_event.py samples-d7/*policy*.xml
    sleep 5
    sudo tail -n 400 /var/ossec/logs/alerts/alerts.log | grep -E "Rule: (10011[6-9]|100120) "

Eight events are sent and six lines should come back: 100117 twice, and one each of 100116, 100118,
100119 and 100120. The other two samples must stay silent.

## 4. Check the victim laptop (elevated PowerShell)

    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    Test-Path $k
    Get-ItemProperty $k
    Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected

- `Test-Path` should say `True`. If it says `False`, the test has no key to write to.
- No `DisableAntiSpyware` should be listed already.
- Both protections should say `True`.

Then check that Sysmon logs this value name. This writes it under a harmless scratch key, looks for
the event, and removes the key:

    $start = Get-Date
    New-Item HKCU:\Software\SysmonTest -Force | Out-Null
    New-ItemProperty HKCU:\Software\SysmonTest -Name DisableAntiSpyware -Value 1 -PropertyType DWord -Force | Out-Null
    Start-Sleep 3
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=13; StartTime=$start} -ErrorAction SilentlyContinue |
        Where-Object Message -match 'SysmonTest' | Format-List TimeCreated, Message
    Remove-Item HKCU:\Software\SysmonTest -Recurse

One event should appear. If none does, the loaded Sysmon config isn't logging the value. Follow
"If the value isn't logged" in `sysmon/defender-policy-note.md`, then repeat this check. Don't rely on
searching the output of `Sysmon64.exe -c`: an empty result there doesn't prove the line is missing.

## 5. Run the regression

Copy `run_atomics.ps1` and `expected_detections.json` to the victim, and `check_detections.py` and
`expected_detections.json` to the machine that runs the checker. Keep Tamper Protection and
real-time protection on. Then run `run_atomics.ps1` and `check_detections.py` as usual.

Test 9 should score PASS with 100116 and 100118, 100117 from its cleanup, and 100105 from Tamper
Protection. If Defender refuses to start the test, it should score PREVENTED with 100120 and 100107.
