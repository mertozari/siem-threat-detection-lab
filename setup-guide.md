# Setup Guide

This is a full walkthrough of how I built this lab from scratch. Assumes VirtualBox is already installed and you have Windows 10 ISO and Ubuntu 22.04 ISO ready.

Estimated time: 3–4 hours on a first run.

---

## Step 1 — VirtualBox Network Setup

Before creating VMs, set up the Host-Only network in VirtualBox:

1. Open VirtualBox → **File** → **Host Network Manager**
2. Create a new host-only adapter if one doesn't exist
3. Set the IPv4 address to `192.168.56.1` (this becomes your host machine's IP on this network)
4. Enable DHCP or set static IPs manually inside each VM (static is cleaner for a lab)

---

## Step 2 — Ubuntu VM (Wazuh Manager)

### 2.1 Create the VM

- Name: `wazuh-manager`
- OS: Ubuntu 22.04 LTS (64-bit)
- RAM: 6144 MB
- Disk: 80 GB (VDI, dynamically allocated)
- Network Adapter 1: Host-Only (`192.168.56.x`)
- Network Adapter 2: NAT (for package installation — disable after setup)

### 2.2 Install Ubuntu

Standard Ubuntu Server install. During setup:
- Hostname: `wazuh-manager`
- Create a user (e.g., `labadmin`)
- Enable OpenSSH server if you want to manage it from your host terminal

Set a static IP after install:

```bash
sudo nano /etc/netplan/00-installer-config.yaml
```

```yaml
network:
  version: 2
  ethernets:
    enp0s3:   # Host-only adapter (name may differ — check with 'ip a')
      addresses:
        - 192.168.56.20/24
      nameservers:
        addresses: [8.8.8.8]
    enp0s8:   # NAT adapter
      dhcp4: true
```

```bash
sudo netplan apply
```

### 2.3 Install Wazuh (All-in-One)

This installs the Wazuh Manager, Indexer, and Dashboard together.

```bash
# Download the installer
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh

# Download the config file
curl -sO https://packages.wazuh.com/4.7/config.yml
```

Edit `config.yml` to set the node IP:

```yaml
nodes:
  indexer:
    - name: node-1
      ip: 192.168.56.20
  server:
    - name: wazuh-1
      ip: 192.168.56.20
  dashboard:
    - name: dashboard
      ip: 192.168.56.20
```

```bash
# Generate certificates
bash wazuh-install.sh --generate-config-files

# Install all components
bash wazuh-install.sh --wazuh-indexer node-1
bash wazuh-install.sh --start-cluster
bash wazuh-install.sh --wazuh-server wazuh-1
bash wazuh-install.sh --wazuh-dashboard dashboard
```

The installer outputs the dashboard admin password — save it.

Access the dashboard at: `https://192.168.56.20` (accept the self-signed cert warning)

Default credentials: `admin` / `<password from installer output>`

---

## Step 3 — Windows 10 VM (Monitored Endpoint)

### 3.1 Create the VM

- Name: `windows-endpoint`
- OS: Windows 10 (64-bit)
- RAM: 4096 MB
- Disk: 60 GB (VDI, dynamically allocated)
- Network: Host-Only

### 3.2 Set Static IP

Inside Windows → Network Settings → Ethernet → Change adapter options → IPv4:
- IP: `192.168.56.10`
- Subnet: `255.255.255.0`
- Gateway: `192.168.56.1`

Confirm connectivity:
```
ping 192.168.56.20
```

### 3.3 Enable Windows Audit Policies

These are required for useful Security Event Logs. Run in an elevated PowerShell:

```powershell
# Enable detailed process tracking
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable

# Enable logon/logoff auditing
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable

# Enable account management
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable

# Include command line in process creation events
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

---

## Step 4 — Install Sysmon

```powershell
# Download Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$env:TEMP\Sysmon.zip"
Expand-Archive -Path "$env:TEMP\Sysmon.zip" -DestinationPath "$env:TEMP\Sysmon"

# Copy our custom config
# (Place sysmon-config.xml from configs/sysmon/ on the VM first)
Copy-Item "\\192.168.56.1\share\configs\sysmon\sysmon-config.xml" -Destination "C:\Sysmon\sysmon-config.xml"

# Install Sysmon with the config
cd "$env:TEMP\Sysmon"
.\Sysmon64.exe -accepteula -i "C:\Sysmon\sysmon-config.xml"
```

Verify it's running:
```powershell
Get-Service Sysmon64
# Status should be: Running
```

Check events are flowing:
```
Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational
```

---

## Step 5 — Install Wazuh Agent (Windows)

```powershell
# Download agent MSI
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.0-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"

# Install with manager IP
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.56.20" WAZUH_REGISTRATION_SERVER="192.168.56.20"
```

After install, copy the agent config from this repo:
```
configs/wazuh/ossec.conf → C:\Program Files (x86)\ossec-agent\ossec.conf
```

Start the agent:
```powershell
NET START WazuhSvc
```

In the Wazuh Dashboard, go to **Agents** — the Windows VM should appear as active within a minute or two.

---

## Step 6 — Load Custom Detection Rules

On the Ubuntu VM:

```bash
# Copy local_rules.xml from this repo to the Wazuh rules directory
sudo cp local_rules.xml /var/ossec/etc/rules/local_rules.xml

# Check syntax
sudo /var/ossec/bin/ossec-logtest

# Restart manager to apply
sudo systemctl restart wazuh-manager
```

Verify in the dashboard: **Management** → **Rules** → search for rule IDs starting with `100000`.

---

## Step 7 — Run Attack Simulations

From the Windows VM, run the simulation scripts to confirm alerts fire:

```powershell
# Test brute force detection
.\scripts\simulate-bruteforce.ps1

# Check Wazuh dashboard for Rule 18152 alerts
```

From Ubuntu (or host with Nmap):
```bash
# Test port scan detection
bash scripts/simulate-portscan.sh 192.168.56.10
```

If alerts appear in the dashboard — the lab is working.

---

## Troubleshooting

**Agent not showing in dashboard**
- Check agent service is running: `NET START WazuhSvc`
- Confirm manager IP is correct in `ossec.conf`
- Check firewall: Windows Firewall may block port 1514

**No Sysmon events in Wazuh**
- Verify `ossec.conf` includes the Sysmon log channel (see `configs/wazuh/ossec.conf`)
- Check Event Viewer → Sysmon/Operational has events

**Dashboard unreachable**
- `sudo systemctl status wazuh-dashboard`
- Give it 60–90 seconds after a restart — OpenSearch takes time to come up

**Rules not matching**
- Run: `sudo /var/ossec/bin/ossec-logtest` and paste a sample log line to test matching
