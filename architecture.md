# Lab Architecture

## Why This Design

The goal was a self-contained environment where I could generate real attack behavior and observe how a SIEM responds — without touching anything outside a controlled network. A host-only VirtualBox network achieves this: the VMs can talk to each other but have no external internet route by default.

I chose Wazuh over Splunk for this lab because:
- Wazuh is fully open source (no data ingest limits)
- The all-in-one installer works cleanly on Ubuntu
- It includes a built-in rule engine, decoder pipeline, and OpenSearch dashboard
- Wazuh agents are lightweight enough to run comfortably on a 4GB Windows VM

---

## VM Specifications

### VM 1 — Windows 10 (Monitored Endpoint)
| Property | Value |
|---|---|
| OS | Windows 10 Pro 22H2 |
| RAM | 4 GB |
| Disk | 60 GB (dynamic) |
| CPU | 2 cores |
| Network | Host-Only: `192.168.56.10` |
| Role | Attack target / log source |

**Software installed:**
- Wazuh Agent 4.7
- Sysmon v15 (custom config)
- Wireshark (capture reference)
- PowerShell 5.1 (attack simulation)

### VM 2 — Ubuntu 22.04 LTS (Wazuh Manager)
| Property | Value |
|---|---|
| OS | Ubuntu 22.04 LTS Server |
| RAM | 6 GB |
| Disk | 80 GB (dynamic) |
| CPU | 2 cores |
| Network | Host-Only: `192.168.56.20` |
| Role | SIEM / log aggregation / alerting |

**Software installed:**
- Wazuh Manager 4.7
- Wazuh Indexer (OpenSearch)
- Wazuh Dashboard
- Filebeat (log forwarding to indexer)

---

## Network Layout

```
Host Machine (VirtualBox)
│
├── Host-Only Network: 192.168.56.0/24
│   ├── Windows 10 VM ─── 192.168.56.10
│   └── Ubuntu VM     ─── 192.168.56.20
│
└── (No external internet access on this adapter by default)
```

A second NAT adapter can be added to either VM if package installation requires internet — but it's disabled during monitoring sessions to keep the environment clean.

---

## Log Flow

```
Windows 10 VM
│
│  1. System activity generates events
│     (logins, process creation, network connections)
│
│  2. Sysmon writes detailed events to:
│     Windows Event Log → Microsoft-Windows-Sysmon/Operational
│
│  3. Wazuh Agent reads:
│     - Windows Security Log (Event IDs: 4624, 4625, 4720, 4688, etc.)
│     - Sysmon Operational Log
│     - System/Application logs
│
│  4. Agent ships encrypted log data to Wazuh Manager
│     (port 1514/UDP or 1514/TCP)
│
▼
Ubuntu VM — Wazuh Manager
│
│  5. Manager receives raw events
│
│  6. Decoder pipeline parses log fields:
│     (user, src_ip, process_name, command_line, etc.)
│
│  7. Rule engine checks decoded events against:
│     - Built-in Wazuh rules (~3,000+ rules)
│     - Custom local_rules.xml (this repo)
│
│  8. Matching events become alerts with severity levels 1–15
│
│  9. Alerts forwarded to Wazuh Indexer (OpenSearch)
│
▼
Wazuh Dashboard (browser → https://192.168.56.20)
│
│  10. Security analyst views:
│      - Alert feed with severity, rule ID, description
│      - Event timeline
│      - Agent status
│      - Custom dashboards
```

---

## Why Sysmon?

Windows Event Logs are useful but incomplete for security monitoring. Sysmon fills the gaps:

| What you need | Windows default | With Sysmon |
|---|---|---|
| Process creation with command line | Partial (EID 4688, requires audit policy) | ✅ EID 1 — full command line always |
| Network connections per process | ❌ | ✅ EID 3 |
| DLL loading | ❌ | ✅ EID 7 |
| File creation with hash | ❌ | ✅ EID 11 |
| DNS queries | ❌ | ✅ EID 22 |
| Parent process tracking | ❌ | ✅ EID 1 (ParentImage + ParentCommandLine) |

With Sysmon running, you see the full picture of what a process does — not just that it ran.

---

## Why Wireshark?

Wireshark on the host provides packet-level visibility that complements SIEM alerts. When an alert fires (e.g., port scan detected), I can cross-reference with a Wireshark capture to see the actual SYN packets — which confirms the alert is firing on real data and not a false positive from log noise.

It also helped me understand what Nmap scans, failed auth attempts, and PowerShell HTTP requests look like on the wire, which is useful context for building better detection rules.

---

## Monitoring Coverage Map

```
Attack Vector             Log Source          Wazuh Rule
─────────────────────────────────────────────────────────
Brute-force login      →  Security EID 4625  →  Rule 18152
PowerShell encoded cmd →  Sysmon EID 1       →  Rule 100003
New admin account      →  Security EID 4720  →  Rule 18153
Port scan              →  Sysmon EID 3       →  Rule 100010
Suspicious parent proc →  Sysmon EID 1       →  Rule 100004
Service installation   →  System EID 7045    →  Rule 18154
```
