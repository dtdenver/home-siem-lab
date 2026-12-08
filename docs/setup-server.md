# Setup: Wazuh Server (Ubuntu VM)

The Wazuh server runs in a VM because the Wazuh indexer requires Intel/AMD Linux. It was
placed on the laptop with the most RAM; the Mac Mini is used later for AI triage, not for
the server.

> Replace `<WAZUH_SERVER_IP>` throughout with your server's static IP.

## VM

- **Host:** Hyper-V on Windows 11 Pro (VirtualBox works on Windows Home).
- **Network:** an **external switch** (Hyper-V) or **bridged** adapter (VirtualBox), so the
  endpoint laptops can reach the server directly on the LAN.
- **Resources:** 4 vCPU, 8 GB RAM, 60 GB disk (Wazuh's quickstart minimum for ≤25 agents).
- **OS:** Ubuntu Server 24.04 LTS, with "Install OpenSSH server" selected.

Give the VM a **static IP** by reserving it in the router's DHCP, so agents always find it.
From then on, administer over SSH from another machine — copy/paste works there, unlike the
Hyper-V console window:

```bash
ssh <ubuntu-user>@<WAZUH_SERVER_IP>
```

## Install Wazuh

```bash
sudo apt update && sudo apt upgrade -y
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a            # all-in-one install
```

Save the admin password the installer prints. Retrieve it later with:

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

Log in at `https://<WAZUH_SERVER_IP>` and accept the self-signed certificate warning
(expected — it's your own server).

**Take VM checkpoints** at clean milestones ("Ubuntu clean," "Wazuh installed") so a mistake
costs minutes, not hours.

## Two gotchas this lab hit

### 1. Clock drift hides alerts

After the host slept, the VM clock fell ~44 minutes behind. Wazuh timestamps every alert
with the server clock, so alerts landed in the past and "Last 15 minutes" searches found
nothing. Fix and prevent:

```bash
sudo timedatectl set-ntp true
sudo systemctl restart systemd-timesyncd
timedatectl        # confirm "System clock synchronized: yes"
```

Also enable **Time synchronization** in the VM's Hyper-V Integration Services.

### 2. The indexer only listens on localhost by default

For the AI triage tool (running on the Mac Mini) to query the indexer over the network, the
REST API must be reachable off-box. By default `network.host` is `127.0.0.1`. Expose only
the REST API to the LAN, leaving the transport layer on localhost:

```yaml
# /etc/wazuh-indexer/opensearch.yml
network.host: "127.0.0.1"
http.host: "0.0.0.0"
```

```bash
sudo systemctl restart wazuh-indexer
```

Verify from another machine:

```bash
curl -k -u admin:'<password>' "https://<WAZUH_SERVER_IP>:9200/_cluster/health?pretty"
```

A `status` of green/yellow confirms it. (This is a home-lab LAN; don't expose port 9200 to
the internet.)

## Deploy the custom rules

```bash
sudo nano /var/ossec/etc/rules/local_rules.xml     # paste from ../rules/local_rules.xml
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager                # expect active (running)
```
