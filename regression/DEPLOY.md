# Deploy and test detection 4 (Defender tampering)

Placeholders in angle brackets are yours to fill in. Keep the real values out of the repo.

| File here | Goes in the repo at |
|-----------|---------------------|
| `rules/defender_tamper_rules.xml` | append to `rules/local_rules.xml` |
| `agent/ossec_conf_defender_snippet.xml` | `docs/` (or wherever your agent setup notes live) |
| `detections/T1562.001-defender-tamper.md` | `detections/` |
| `../detection-regression/*` (updated kit, `replay_windows_event.py`, `samples/`) | `regression/` |

## 1. Add the rules on the Wazuh manager

From the laptop that has the repo, copy the rule file and the replay tool to the VM:

```bash
scp rules/defender_tamper_rules.xml <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/
scp -r regression/replay_windows_event.py regression/samples <WAZUH_USER>@<WAZUH_SERVER_IP>:/tmp/
```

On the Wazuh VM:

```bash
timedatectl                       # "System clock synchronized: yes" (lesson from Dec 20)
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-$(date +%F)
sudo bash -c 'cat /tmp/defender_tamper_rules.xml >> /var/ossec/etc/rules/local_rules.xml'
sudo /var/ossec/bin/wazuh-analysisd -t    # no ERROR lines = rules parse
sudo systemctl restart wazuh-manager
sudo grep -c 'rule id="10010[3-5]"' /var/ossec/etc/rules/local_rules.xml   # expect 3
```

If `wazuh-analysisd -t` shows an error, restore the backup with
`sudo cp /var/ossec/etc/rules/local_rules.xml.bak-<DATE> /var/ossec/etc/rules/local_rules.xml`.

## 2. Unit-test the rules (instead of wazuh-logtest)

`wazuh-logtest` can't test Windows rules. It decodes a pasted event as plain JSON, so
Wazuh's Windows base rule 60000 never matches, and neither does anything under it. The
replay tool sends the event through the manager's real Windows decoder instead:

```bash
cd /tmp
sudo /var/ossec/framework/python/bin/python3 replay_windows_event.py samples/*.xml
sleep 3
sudo tail -n 60 /var/ossec/logs/alerts/alerts.log | grep -E "Rule: (100103|100104|100105|92027|92008)"
```

Expected: one line each for **100103**, **100104**, **100105** and **92027**, and **no 92008**.
The cleanup sample must produce no alert. These alerts show agent `000` (the manager),
so they never count toward a regression run.

## 3. Collect the Defender channel on both Windows laptops

Do this on the victim laptop and the control laptop. Open Notepad as Administrator and
edit `C:\Program Files (x86)\ossec-agent\ossec.conf`. Inside `<ossec_config>`, next to the
Sysmon and PowerShell `<localfile>` blocks, paste:

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Then, in an elevated PowerShell:

```powershell
Restart-Service -Name wazuh
Get-Service wazuh                       # Running
Start-MpScan -ScanType QuickScan        # creates Defender Events 1000/1001 to prove the channel flows
Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, IsTamperProtected
```

- `AMRunningMode` should say `Normal`. If it says `Passive`, another antivirus (Norton?)
  owns the laptop, and only 100103 will fire.
- `IsTamperProtected` tells you which outcome rule to expect: `True` means 100105, `False` means 100104.

In the dashboard, search
`agent.name:"<VICTIM_AGENT_NAME>" and data.win.system.channel:"Microsoft-Windows-Windows Defender/Operational"`
over the last 15 minutes. Scan-started and scan-finished alerts (rules 62107 and 62108)
mean the channel is arriving.

## 4. Check the Atomic test (victim laptop, elevated PowerShell)

```powershell
Import-Module C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1
Test-Path C:\AtomicRedTeam\atomics\T1562.001\T1562.001.yaml
Test-Path C:\AtomicRedTeam\atomics\T1685\T1685.yaml
```

One of the two should be `True`. Your copy is probably the older one (`T1562.001`), and
`run_atomics.ps1` handles either. Show the commands without running them:

```powershell
Invoke-AtomicTest T1562.001 -TestNames "Tamper with Windows Defender ATP PowerShell" -ShowDetails
```

(Use `T1685` if that is the folder you have.) You should see four `Set-MpPreference ... 1`
lines and a cleanup with the same four set to `0`.

## 5. Run the regression

Copy the updated `regression/` folder to the victim laptop, then:

```powershell
cd C:\path\to\home-siem-lab\regression
.\run_atomics.ps1 -ExpectedHost <VICTIM_HOSTNAME>
```

Type `YES`. The Defender test prints Defender's state before the test and after cleanup.
After cleanup, `RealTimeProtectionEnabled` must be `True`. If the script warns that it
isn't, turn it on in **Windows Security > Virus & threat protection** before you go on.

Copy `runs\run-<id>.json` to the machine that runs the checker, then:

```bash
cd home-siem-lab/regression
python3 check_detections.py --manifest run-<id>.json --insecure
```

Expected:

```
  [PASS] T1562.001  T1562.001-defender-tamper  rules: 100103, 100104 (optional, not seen), 100105 (optional)
  Score: 7/7 tests passed, 8/8 expected rules fired
  Optional outcome rules seen: 100105
  Control laptop false-positive check: clean
```

With Tamper Protection on, you'll see 100105. With it off, you'll see 100104. Either way
the test passes as long as 100103 fired.

To try only the new test first, add `-Only T1562.001-defender-tamper` to `run_atomics.ps1`.
The checker will then fail the run, because the other six tests are "not run". That is by
design, so do a full run for the report you commit.

## 6. Commit

```bash
git add rules/local_rules.xml detections/T1562.001-defender-tamper.md regression/ README.md
git status          # make sure no .env, runs/ or *.pem files are listed
git commit -m "Add detection 4: Defender tampering (T1562.001/T1685), rules 100103-100105, regression test 7"
git push
```

Also update the main README using the row at the end of the detection write-up.
