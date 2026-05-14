# Detection Rules

Custom Wazuh rules for this lab, stored in `configs/wazuh/local_rules.xml`.

Wazuh's rule severity scale: 1 (informational) → 15 (critical). Rules below 7 don't generate visible alerts by default. My lab rules start at severity 7 to ensure everything surfaces.

---

## Rule ID Namespace

Custom rules use IDs starting at `100000` to avoid conflicting with Wazuh's built-in rules (which top out around `99999`).

---

## Scenario 1 — Brute-Force Login Detection

**What I'm detecting:** Multiple failed Windows logon attempts from the same source in a short time window.

**Event source:** Windows Security Log, Event ID `4625` (An account failed to log on)

**How Wazuh handles frequency:** The `frequency` and `timeframe` fields create a sliding window rule — if the parent rule fires N times within T seconds, the child rule triggers.

```xml
<!-- Parent: single failed login -->
<rule id="100001" level="5">
  <if_sid>18152</if_sid>
  <!-- 18152 is Wazuh's built-in Windows failed logon rule -->
  <description>Windows failed logon attempt</description>
  <group>authentication_failure,windows,</group>
</rule>

<!-- Child: brute-force pattern -->
<rule id="100002" level="10" frequency="5" timeframe="120">
  <if_matched_sid>100001</if_matched_sid>
  <same_source_ip />
  <description>Possible brute-force attack: 5+ failed logons from same IP in 2 minutes</description>
  <group>authentication_failure,brute_force,windows,</group>
  <mitre>
    <id>T1110</id>
  </mitre>
</rule>
```

**Tested with:** `simulate-bruteforce.ps1` — loops failed `net use` auth attempts against the local machine.

**Notes:** The built-in rule 18152 already catches EID 4625. My rule 100002 adds the frequency correlation layer on top of it.

---

## Scenario 2 — Suspicious PowerShell Execution

**What I'm detecting:** PowerShell running with encoded commands (`-EncodedCommand` or `-enc`) or invoking `IEX` (Invoke-Expression). These are common in post-exploitation payloads.

**Event source:** Sysmon Event ID 1 (Process Create) — captures full command line.

```xml
<rule id="100003" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image">powershell.exe</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|-EncodedCommand|IEX|Invoke-Expression|downloadstring|WebClient)</field>
  <description>Suspicious PowerShell execution: encoded command or download cradle detected</description>
  <group>attack,execution,powershell,windows,</group>
  <mitre>
    <id>T1059.001</id>
  </mitre>
</rule>
```

**Regex breakdown:**
- `(?i)` — case-insensitive match
- `-enc|-EncodedCommand` — encoded command flags (common obfuscation)
- `IEX|Invoke-Expression` — inline code execution
- `downloadstring|WebClient` — download cradles used to pull payloads from the internet

**Severity 12** — this is nearly always worth investigating.

---

## Scenario 3 — Suspicious Process Parent (Office Spawning Shell)

**What I'm detecting:** Microsoft Office applications spawning `cmd.exe` or `powershell.exe` — a classic indicator of a malicious macro or document exploit.

**Event source:** Sysmon EID 1 (includes `ParentImage` field)

```xml
<rule id="100004" level="13">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)(WINWORD|EXCEL|POWERPNT|OUTLOOK)\.exe</field>
  <field name="win.eventdata.image" type="pcre2">(?i)(cmd|powershell|wscript|cscript|mshta)\.exe</field>
  <description>Suspicious parent process: Office application spawned a shell or script interpreter</description>
  <group>attack,execution,initial_access,windows,</group>
  <mitre>
    <id>T1566.001</id>
    <id>T1059</id>
  </mitre>
</rule>
```

**Why this matters:** Legitimate Office use rarely spawns `cmd.exe` directly. This pattern should have a very low false-positive rate in most environments.

---

## Scenario 4 — New Local Administrator Account Created

**What I'm detecting:** A new user account being created, followed by that account being added to the local Administrators group.

**Event source:** Windows Security Log
- EID `4720` — A user account was created
- EID `4732` — A member was added to a security-enabled local group

```xml
<!-- Account creation -->
<rule id="100005" level="7">
  <if_sid>18153</if_sid>
  <!-- 18153 is Wazuh's built-in new account rule (EID 4720) -->
  <description>New Windows user account created</description>
  <group>account_management,windows,</group>
</rule>

<!-- Added to admins group -->
<rule id="100006" level="10">
  <if_sid>18158</if_sid>
  <!-- 18158 covers EID 4732 -->
  <field name="win.eventdata.targetUserName" type="pcre2">(?i)administrators</field>
  <description>User account added to local Administrators group</description>
  <group>account_management,privilege_escalation,windows,</group>
  <mitre>
    <id>T1136.001</id>
  </mitre>
</rule>
```

---

## Scenario 5 — Port Scan Detection (via Sysmon Network Events)

**What I'm detecting:** A single source IP making rapid TCP connections to many different ports on the Windows VM — characteristic of a port scan.

**Event source:** Sysmon EID 3 (Network Connection)

```xml
<!-- Individual connection (parent) -->
<rule id="100009" level="3">
  <if_group>sysmon_event3</if_group>
  <description>Sysmon: outbound network connection logged</description>
  <group>network,sysmon,windows,</group>
</rule>

<!-- Rapid port variation from same source (child - frequency rule) -->
<rule id="100010" level="10" frequency="15" timeframe="30">
  <if_matched_sid>100009</if_matched_sid>
  <same_source_ip />
  <description>Possible port scan: 15+ connections from same source IP in 30 seconds</description>
  <group>network,recon,port_scan,windows,</group>
  <mitre>
    <id>T1046</id>
  </mitre>
</rule>
```

**Limitation:** Sysmon EID 3 doesn't give you total port count directly — the frequency rule here fires on connection volume, which is a reasonable proxy for scanning behavior. A more precise approach would require Zeek or Windows Filtering Platform logs.

---

## Scenario 6 — Suspicious Service Installation

**What I'm detecting:** A new Windows service being installed — commonly used for persistence by malware.

**Event source:** Windows System Log, EID `7045` (A new service was installed)

```xml
<rule id="100007" level="11">
  <if_sid>7045</if_sid>
  <field name="win.system.eventID">7045</field>
  <description>New Windows service installed — verify this is expected</description>
  <group>persistence,windows,</group>
  <mitre>
    <id>T1543.003</id>
  </mitre>
</rule>
```

---

## Rule Severity Reference

| Level | Meaning | Action |
|---|---|---|
| 1–6 | Low / informational | Logged, not alerted |
| 7–9 | Medium | Dashboard alert |
| 10–11 | High | Investigate promptly |
| 12–13 | Critical | Immediate review |
| 14–15 | Maximum | Incident-level response |

---

## MITRE ATT&CK Coverage

| Technique ID | Name | Rule(s) |
|---|---|---|
| T1110 | Brute Force | 100001, 100002 |
| T1059.001 | PowerShell | 100003 |
| T1059 | Command and Scripting Interpreter | 100004 |
| T1566.001 | Spearphishing Attachment | 100004 |
| T1136.001 | Create Local Account | 100005, 100006 |
| T1543.003 | Windows Service | 100007 |
| T1046 | Network Service Discovery | 100009, 100010 |
