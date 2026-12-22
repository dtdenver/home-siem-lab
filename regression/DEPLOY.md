# Deploy detection 5

## 1. Copy to the Wazuh VM (from this folder)

    scp rules/defender_block_rules.xml regression/replay_windows_event.py <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/
    scp -r regression/samples <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/samples5

## 2. Add the rules (Wazuh VM)

    chronyc tracking | grep "System time"
    sudo test -f /var/ossec/etc/rules/local_rules.xml.bak-d5 || sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-d5
    sudo cp /var/ossec/etc/rules/local_rules.xml.bak-d5 /var/ossec/etc/rules/local_rules.xml
    sudo bash -c 'cat /tmp/defender_block_rules.xml >> /var/ossec/etc/rules/local_rules.xml'
    sudo /var/ossec/bin/wazuh-analysisd -t
    sudo systemctl restart wazuh-manager

If `-t` prints an ERROR, copy the `.bak-d5` file back before restarting.

## 3. Unit-test with sample events (Wazuh VM)

    cd /tmp
    sudo /var/ossec/framework/python/bin/python3 replay_windows_event.py samples5/*.xml
    sleep 5
    sudo grep -E "Rule: (10010[6-9]|10011[01]|62123|62124|62125) " /var/ossec/logs/alerts/alerts.log | tail -n 11

Expect one 100106, one 100109, one 100110, one 100111, four 100107 and three 100108, and none of the 62xxx rules.

## 4. Run the regression with Defender fully on

Copy `check_detections.py` and `expected_detections.json` into `regression/` on the machine
that runs the checker, then run `run_atomics.ps1` and `check_detections.py` as usual.
Tests 5 and 6 should score PREVENTED. Test 7 is PREVENTED if Defender refuses to start it, or
PASS if it starts and Tamper Protection blocks the change.
