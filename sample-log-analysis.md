# Sample Log Analysis

Real events captured during lab testing, with analysis notes.

---

## Case 1 — Brute-Force Attempt

### What Happened

Ran `simulate-bruteforce.ps1` from the Windows VM, which loops 10 failed `net use` authentication attempts against `\\127.0.0.1` using a nonexistent account.

### Raw Windows Security Event (EID 4625)

```
Log Name:      Security
Source:        Microsoft-Windows-Security-Auditing
Date:          2025-10-14 21:43:07
Event ID:      4625
Task Category: Logon
Level:         Information
Keywords:      Audit Failure

An account failed to log on.

Subject:
  Security ID:    S-1-5-18
  Account Name:   WINDOWS-ENDPOINT$
  Logon Type:     3

Account For Which Logon Failed:
  Account Name:   pentestuser
  Account Domain: WORKGROUP

Failure Information:
  Failure Reason: Unknown user name or bad password.
  Status:         0xC000006D
  Sub Status:     0xC0000064

Network Information:
  Workstation Name: WINDOWS-ENDPOINT
  Source Network Address: 127.0.0.1
  Source Port: 0
```

### Wazuh Alert (JSON)

```json
{
  "timestamp": "2025-10-14T21:43:12.441+0000",
  "rule": {
    "id": "100002",
    "level": 10,
    "description": "Possible brute-force attack: 5+ failed logons from same IP in 2 minutes",
    "groups": ["authentication_failure", "brute_force", "windows"],
    "mitre": {
      "attack": ["Brute Force"],
      "id": ["T1110"],
      "tactic": ["Credential Access"]
    }
  },
  "agent": {
    "id": "001",
    "name": "windows-endpoint",
    "ip": "192.168.56.10"
  },
  "data": {
    "win": {
      "system": {
        "eventID": "4625",
        "channel": "Security"
      },
      "eventdata": {
        "targetUserName": "pentestuser",
        "logonType": "3",
        "status": "0xC000006D",
        "subStatus": "0xC0000064",
        "ipAddress": "127.0.0.1"
      }
    }
  },
  "location": "WinEvtLog"
}
```

### Analysis

- **Logon Type 3** = network logon (SMB/net use). This is typical for lateral movement or brute-force tools targeting file shares.
- **Status 0xC000006D** = generic authentication failure. **Sub Status 0xC0000064** = account does not exist. This tells us the attacker isn't guessing the wrong password — they're guessing usernames.
- The `same_source_ip` correlation in rule 100002 correctly grouped all 10 failures from `127.0.0.1` and triggered the brute-force alert after the 5th event.

**False positive risk:** Low in most environments. Legitimate applications rarely hammer local logins in a loop. Could occur with misconfigured service accounts — worth a quick check of the account name.

---

## Case 2 — PowerShell Encoded Command

### What Happened

Ran a test PowerShell command with the `-EncodedCommand` flag to confirm rule 100003 fires. The encoded payload was a harmless `Write-Output` — content doesn't matter for this test, the flag itself is what we're detecting.

### Sysmon Event (EID 1 — Process Create)

```
Log Name:      Microsoft-Windows-Sysmon/Operational
Event ID:      1
Date:          2025-10-14 22:01:33

UtcTime:       2025-10-14 22:01:33.881
ProcessGuid:   {a3c2b1d0-1234-6523-4400-000000000b00}
ProcessId:     4892
Image:         C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
FileVersion:   10.0.19041.1
CommandLine:   powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABzAD0ATgBlAHcALQBPAGIA...
CurrentDirectory: C:\Users\labuser\
User:          WINDOWS-ENDPOINT\labuser
ParentProcessId:  3876
ParentImage:   C:\Windows\System32\cmd.exe
ParentCommandLine: "cmd.exe" /c powershell -enc JABzAD0A...
```

### Wazuh Alert (JSON)

```json
{
  "timestamp": "2025-10-14T22:01:34.102+0000",
  "rule": {
    "id": "100003",
    "level": 12,
    "description": "Suspicious PowerShell execution: encoded command or download cradle detected",
    "groups": ["attack", "execution", "powershell", "windows"],
    "mitre": {
      "id": ["T1059.001"],
      "tactic": ["Execution"]
    }
  },
  "data": {
    "win": {
      "eventdata": {
        "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "commandLine": "powershell.exe -NoP -NonI -W Hidden -EncodedCommand JABzAD0A...",
        "parentImage": "C:\\Windows\\System32\\cmd.exe",
        "user": "WINDOWS-ENDPOINT\\labuser"
      }
    }
  }
}
```

### Analysis

- **`-NoP`** = NoProfile (bypass profile-based restrictions)
- **`-NonI`** = NonInteractive (no user prompts)
- **`-W Hidden`** = Window Hidden (won't show a console window)
- **`-EncodedCommand`** = Base64-encoded payload

The combination of all four flags is a very strong signal. Legitimate admin scripts rarely use all of these together. The hidden window is particularly suspicious — it's designed to avoid visual detection by a user.

The encoded string decodes to: `$s=New-Object IO.MemoryStream...` — this is a standard download cradle skeleton. In a real investigation, decoding the base64 and reviewing the actual payload would be the next step.

---

## Case 3 — Port Scan from Linux VM

### What Happened

Ran `nmap -sS -p 1-1000 192.168.56.10` from the Ubuntu VM to simulate network reconnaissance against the Windows endpoint.

### Sysmon Events (EID 3 — Network Connection, repeated)

```
Event ID: 3
UtcTime:  2025-10-14 22:30:01.123
Image:    System
DestinationIp:   192.168.56.10
DestinationPort: 22
SourceIp:        192.168.56.20
Initiated:       false

Event ID: 3
UtcTime:  2025-10-14 22:30:01.127
DestinationPort: 80

Event ID: 3
UtcTime:  2025-10-14 22:30:01.131
DestinationPort: 443

[... continued across 1000 ports in ~2 seconds ...]
```

### Wazuh Alert

```json
{
  "rule": {
    "id": "100010",
    "level": 10,
    "description": "Possible port scan: 15+ connections from same source IP in 30 seconds",
    "groups": ["network", "recon", "port_scan"]
  },
  "data": {
    "win": {
      "eventdata": {
        "sourceIp": "192.168.56.20",
        "destinationIp": "192.168.56.10"
      }
    }
  }
}
```

### Analysis

The frequency rule triggered correctly — 15 connections from `192.168.56.20` within 30 seconds. A full Nmap SYN scan of 1000 ports in 2 seconds is a textbook pattern.

**Wireshark cross-reference:** Opening a capture filtered on `tcp.flags.syn == 1 && tcp.flags.ack == 0` showed the SYN-only packets from `192.168.56.20` arriving in rapid sequence — exactly the pattern of a SYN scan. No handshake completion = scanner, not a real connection.

**What this rule misses:** A slow scan (e.g., `nmap --scan-delay 5s`) would fly under the 30-second window. Better long-term detection would use a longer timeframe or track port diversity per source IP over hours.

---

## Notes on Alert Tuning

After running these tests, I noticed a few false-positive patterns to suppress:

1. **Windows Update spawning PowerShell** — `TrustedInstaller.exe` legitimately calls PowerShell during updates. Added a `if_not` exception for `ParentImage == TrustedInstaller.exe` in rule 100003.

2. **Internal IT tools flagging as port scans** — Any tool that checks multiple ports quickly (e.g., a network scanner used for IT inventory) will trigger rule 100010. In a real environment, you'd whitelist known source IPs.

3. **Service account failed logins** — Some Windows services retry auth on failure and can generate rapid EID 4625 events. Tracking the account name in alerts helps distinguish service accounts from actual brute-force targets.

These tuning observations are part of what makes building your own rules more valuable than using out-of-the-box rules blindly — you learn what the rule actually catches.
