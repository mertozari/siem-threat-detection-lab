# Future Improvements

Things I want to add to this lab. Ordered roughly by priority and effort.

---

## Near-Term (Next Few Weeks)

### Add Kali Linux VM as Dedicated Attack Machine
Currently using the Ubuntu manager VM and PowerShell scripts for attack simulation, which isn't ideal — mixing the attacker and defender on the same machine. Adding a dedicated Kali VM on the host-only network would make the attack/defense boundary clean and let me use real tools (Metasploit, Hydra, etc.) for more realistic simulations.

### Sigma Rule Integration
Sigma is a vendor-neutral detection rule format. I want to experiment with converting community Sigma rules into Wazuh format using `sigma-cli` or `pySigma`. This would expose me to how detection rules are shared across the industry and whether the logic translates cleanly across SIEM platforms.

### Email/Slack Alerting
Wazuh supports integration hooks. Setting up a webhook to post high-severity alerts (level ≥ 10) to a Slack channel would make the lab feel more like a real SOC setup and teach me how alerting pipelines work in practice.

---

## Medium-Term

### Python Alert Parser
Write a small Python script that reads Wazuh's JSON alert log (`/var/ossec/logs/alerts/alerts.json`) and produces a daily summary — top rules firing, top source IPs, severity breakdown. This would be a useful portfolio piece on its own and builds scripting skills relevant to SOC analyst work.

### VirusTotal API Enrichment
When Wazuh detects a suspicious hash (Sysmon EID 1 captures SHA256 of every process), automatically query VirusTotal to check if it's a known malicious file. This is basic IOC enrichment — something real SOC tools do automatically.

### Lateral Movement Scenarios
Currently the lab only has one endpoint. With a second Windows VM, I can simulate:
- Pass-the-hash attacks
- PsExec-based remote execution
- WMI lateral movement
These require more complex Wazuh rules and would push the detection engineering complexity significantly.

### Zeek (Bro) for Network Monitoring
Sysmon's EID 3 gives network connections per process, but it's not a full network monitor. Adding Zeek on the Ubuntu VM (listening on the virtual network interface) would provide connection logs, DNS logs, and HTTP logs — allowing detection of C2 beaconing patterns, suspicious DNS queries, and anomalous HTTP user agents.

---

## Long-Term / Stretch Goals

### MISP Threat Intelligence Integration
MISP is an open-source threat intelligence platform. Integrating it with Wazuh would allow alerts to be automatically enriched with IOCs from threat intel feeds — matching file hashes, IPs, and domains against known indicators.

### Ansible Lab Provisioning
Right now, setting up the lab is a manual 3-4 hour process. Writing Ansible playbooks to automate the VM configuration, package installation, and rule deployment would make the lab reproducible and demonstrates infrastructure-as-code skills.

### Atomic Red Team Integration
The Atomic Red Team project provides small, unit-test-style attack simulations for each MITRE ATT&CK technique. Running these against the lab systematically would let me measure which techniques I detect, which I miss, and which generate too many false positives — essentially building a detection coverage matrix.

### Build a Dashboards-as-Code Setup
Export the Wazuh/OpenSearch dashboard configurations as JSON and version-control them in this repo. That way, a fresh lab can have dashboards restored in minutes rather than built manually.

---

## Known Current Limitations

- **No network-layer detection** — Sysmon only logs connections initiated by processes. A network tap (Zeek, Suricata) would catch traffic that bypasses endpoint logging.
- **Single endpoint** — Many attack techniques (lateral movement, domain attacks) require multiple machines.
- **No persistence across VM snapshots** — If I revert the Windows VM to a clean snapshot, all Wazuh agent config needs to be reapplied. Worth scripting.
- **Port scan rule is noisy** — The current frequency-based rule will false-positive on aggressive legitimate scanners. Needs source IP allowlisting for lab-internal traffic.
