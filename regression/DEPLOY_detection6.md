# Deploy detection 6

Placeholders in angle brackets are yours to fill in. Keep the real values out of the repo.

## 1. Copy to the Wazuh VM (PowerShell, from the `home-siem-lab` folder)

    scp rules\defender_exclusion_rules.xml regression\replay_windows_event.py <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/
    scp -r regression\samples <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/samples-d6

## 2. Add the rules (Wazuh VM)

    R=/var/ossec/etc/rules/local_rules.xml
    sudo test -f $R.bak-d6 || sudo cp -p $R $R.bak-d6
    sudo cp -p $R.bak-d6 $R
    sudo bash -c "cat /tmp/defender_exclusion_rules.xml >> $R"
    sudo grep -cE 'rule id="(10010[0-9]|10011[0-5])"' $R
    sudo /var/ossec/bin/wazuh-analysisd -t

The count should be 16, and `-t` should print no ERROR. If both are right:

    sudo systemctl restart wazuh-manager

Otherwise put the backup back: `sudo cp -p $R.bak-d6 $R`.

## 3. Unit-test with sample events (Wazuh VM)

    cd /tmp
    sudo /var/ossec/framework/python/bin/python3 replay_windows_event.py samples-d6/*exclusion*.xml samples-d6/defender_5007_other_change.xml
    sleep 5
    sudo tail -n 400 /var/ossec/logs/alerts/alerts.log | grep -E "Rule: (10011[2-5]|62154|92027) "

Expect six lines: one each of 100112, 100113, 100114, 100115, 62154 and 92027.

## 4. Check the victim laptop (elevated PowerShell)

    Get-MpPreference | Select-Object Exclusion*
    Invoke-AtomicTest T1562.001 -TestNames "Tamper with Windows Defender Evade Scanning -Folder" -ShowDetails

`C:\Temp` must not be listed already, because the test's cleanup removes it. Use `T1685` in the
second command if that is the folder your Atomic copy has.

## 5. Run the regression

Copy `run_atomics.ps1` and `expected_detections.json` to the victim, and `expected_detections.json`
to the machine that runs the checker. Keep Tamper Protection and real-time protection on. Then run
`run_atomics.ps1` and `check_detections.py` as usual.

Test 8 should score PASS with 100112 and 100113, and 100114 from its cleanup. If Defender refuses
to start it, it should score PREVENTED with 100115 and 100107.
