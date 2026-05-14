# 🔵 SIEM Threat Detection & Monitoring Lab

> A personal cybersecurity home lab built to practice blue team fundamentals — log analysis, threat detection, and security monitoring using Wazuh, Sysmon, and VirtualBox.

---

## Overview

This project documents the setup and operation of a self-contained virtual security operations environment. The goal was to build something that mirrors a real SOC workflow at a small scale: ingest logs from multiple endpoints, write detection rules for realistic attack scenarios, and practice identifying suspicious behavior in the data.

This is not a CTF writeup or a tutorial follow-along — it's a lab I built to actually understand what defenders see, and why. Everything here was configured manually, tested, and documented as I went.

**Lab Status:** Active | Wazuh 4.7 | VirtualBox 7.0

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     VirtualBox Host                      │
│                                                         │
│  ┌──────────────────┐       ┌──────────────────────┐   │
│  │  Windows 10 VM   │       │  Ubuntu 22.04 VM     │   │
│  │  (Monitored)     │       │  (Wazuh Manager +    │   │
│  │                  │       │   Elasticsearch)     │   │
│  │  - Wazuh Agent   │──────▶│                      │   │
│  │  - Sysmon        │  Log  │  - Wazuh Dashboard   │   │
│  │  - Wireshark     │ Flow  │  - Alert Engine      │   │
│  └──────────────────┘       └──────────────────────┘   │
│                                                         │
│  Network: Host-Only Adapter (192.168.56.0/24)          │
└─────────────────────────────────────────────────────────┘
```

Logs from the Windows VM are shipped via the Wazuh agent to the Wazuh Manager running on Ubuntu. The manager decodes, parses, and runs detection rules against every event. Alerts are visible in the Wazuh Dashboard (OpenSearch-based). Wireshark runs on the host for packet-level visibility.

See [`docs/architecture.md`](docs/architecture.md) for the full breakdown.

---

## Technologies Used

| Tool | Role |
|---|---|
| **Wazuh 4.7** | SIEM / log aggregation / alert engine |
| **Sysmon** | Windows endpoint telemetry |
| **VirtualBox 7.0** | Hypervisor / lab isolation |
| **Windows 10** | Monitored endpoint |
| **Ubuntu 22.04** | Wazuh Manager host |
| **Wireshark** | Network traffic analysis |
| **PowerShell** | Attack simulation / scripting |

---

## Detection Scenarios Implemented

| # | Scenario | Technique | Status |
|---|---|---|---|
| 1 | Brute-force login attempts | Multiple failed auth events | ✅ Active |
| 2 | Suspicious PowerShell execution | Encoded commands, `IEX` usage | ✅ Active |
| 3 | Network port scanning | Nmap SYN scan from external host | ✅ Active |
| 4 | New local admin account creation | `net user /add` + group add | ✅ Active |
| 5 | Unusual process spawning | `cmd.exe` child of `Word.exe` | ✅ Active |
| 6 | Lateral movement simulation | PsExec-style remote execution | 🔄 In Progress |
| 7 | Large outbound data transfer | Anomalous byte count on egress | 🔄 In Progress |

---

## Repository Structure

```
siem-threat-detection-lab/
│
├── README.md
├── .gitignore
│
├── docs/
│   ├── architecture.md          # Lab design and data flow
│   ├── setup-guide.md           # Full installation walkthrough
│   ├── detection-rules.md       # Custom Wazuh rules with explanations
│   ├── sample-log-analysis.md   # Real event analysis examples
│   └── future-improvements.md  # Roadmap
│
├── configs/
│   ├── sysmon/
│   │   └── sysmon-config.xml    # Sysmon configuration (SwiftOnSecurity-based)
│   └── wazuh/
│       ├── ossec.conf           # Wazuh agent config (Windows)
│       ├── local_rules.xml      # Custom detection rules
│       └── decoder-examples.xml # Log decoder reference
│
├── logs/
│   └── samples/
│       ├── failed-logins.log        # Sample Windows Security event logs
│       ├── powershell-suspicious.log
│       └── port-scan-detected.log
│
├── scripts/
│   ├── simulate-bruteforce.ps1  # PowerShell attack simulation
│   └── simulate-portscan.sh     # Nmap scan trigger (from Linux VM)
│
└── screenshots/
    └── README.md                # Screenshot placeholders + descriptions
```

---

## Setup Summary

Full guide in [`docs/setup-guide.md`](docs/setup-guide.md), but the rough flow is:

1. Install VirtualBox, create both VMs on a host-only network
2. Install Wazuh all-in-one on Ubuntu (`wazuh-install.sh`)
3. Install Wazuh Agent + Sysmon on Windows 10
4. Import custom Sysmon config (`configs/sysmon/sysmon-config.xml`)
5. Add custom detection rules to Wazuh (`configs/wazuh/local_rules.xml`)
6. Trigger attack simulations and observe alerts in the dashboard

---

## Screenshots

> Screenshots are stored in `/screenshots/`. See [`screenshots/README.md`](screenshots/README.md) for descriptions of each.

| Preview | Description |
|---|---|
| `dashboard-overview.png` | Wazuh main security dashboard |
| `brute-force-alert.png` | Alert triggered by failed login rule |
| `sysmon-powershell.png` | Suspicious PowerShell event in event viewer |
| `port-scan-alert.png` | Nmap scan detected via Wazuh rule |
| `event-timeline.png` | Correlated event timeline view |

---

## Learning Outcomes

Working through this lab gave me practical exposure to:

- How SIEMs ingest and normalize logs from different sources
- Writing custom detection rules (Wazuh XML rule syntax)
- Understanding what "noisy" vs. genuinely suspicious events look like
- Reading Windows Security Event IDs (4625, 4688, 4720, 7045, etc.)
- Sysmon telemetry and what each event type captures
- The difference between detection engineering and log monitoring
- Network-level visibility using Wireshark alongside endpoint logs

---

## CV Description

> **SIEM Threat Detection & Monitoring Lab** | *Personal Project* | 2025–Present
> Built a virtualized security operations environment using Wazuh SIEM, Sysmon, and VirtualBox to simulate and detect realistic attack scenarios. Configured custom detection rules for brute-force attempts, suspicious PowerShell execution, unauthorized account creation, and network scanning. Analyzed Windows Security and Sysmon event logs to validate alert fidelity and reduce false positives. Gained practical experience in log ingestion, SIEM rule engineering, and blue team fundamentals.

---

## Skills Demonstrated

`SIEM` `Log Analysis` `Threat Detection` `Wazuh` `Sysmon` `Windows Event Logs` `Detection Engineering` `Incident Response Fundamentals` `Network Monitoring` `Wireshark` `Virtualization` `PowerShell` `Linux Administration` `Security Operations`

---

## Future Work

- Add a Kali Linux VM for more realistic red team simulation
- Integrate VirusTotal API for automated IOC enrichment
- Build a Python script to parse and summarize Wazuh alert JSON
- Explore Sigma rule conversion to Wazuh format
- Set up email/Slack alerting for high-severity events

See [`docs/future-improvements.md`](docs/future-improvements.md) for the full roadmap.

---

*Built by Mert Ozari — Computer Systems student, Riga Technical University*
*This project is for educational purposes only. All attack simulations were conducted in an isolated, self-contained virtual environment.*
