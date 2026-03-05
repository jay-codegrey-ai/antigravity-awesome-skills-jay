---
name: mitre-attck-detection-rules
description: "Write Sigma, Splunk SPL, KQL, and Elastic EQL detection rules mapped to specific ATT&CK techniques with false positive tuning and coverage scoring."
category: security
risk: safe
source: community
date_added: "2026-03-05"
---

# MITRE ATT&CK Detection Rules

## Overview

A workflow for authoring, validating, and deploying detection rules (Sigma, Splunk SPL, KQL, Elastic EQL) mapped to specific MITRE ATT&CK technique IDs. Covers log source identification per technique, rule authoring with confidence tuning, SIEM-specific translation, false positive reduction, and detection coverage scoring against the ATT&CK matrix.

## When to Use This Skill

- Use when building detection coverage for specific ATT&CK techniques identified in a gap analysis
- Use when translating a Sigma rule to a SIEM-specific query (Splunk, Elastic, Sentinel, Chronicle)
- Use when reviewing detection rules for quality and coverage completeness
- Use when hardening detection after an incident revealed blind spots (from `@mitre-attck-mapper`)
- Use when a purple team exercise identifies techniques with no detection

## How It Works

### Phase 1: Technique → Log Source Mapping

Before writing rules, identify what logs capture each technique.

**Windows log sources by technique:**
| Technique | Log Source | Key Event IDs |
|---|---|---|
| T1059.001 PowerShell | Windows PowerShell, Sysmon | 4103 (Module logging), 4104 (ScriptBlock), 1 (Process Create) |
| T1059.003 cmd.exe | Sysmon | 1 (Process Create with cmd.exe parent) |
| T1003.001 LSASS Dump | Sysmon | 10 (ProcessAccess to lsass.exe) |
| T1053.005 Scheduled Task | Security | 4698 (Task Created), 4702 (Task Updated) |
| T1547.001 Registry Run | Sysmon | 13 (RegistryEvent: SetValue on Run keys) |
| T1543.003 New Service | System, Security | 7045 (New Service), 4697 |
| T1070.001 Log Clearing | Security | 1102 (Audit log cleared), 104 (System log cleared) |
| T1021.002 SMB Lateral Movement | Security | 4624 (Type 3 logon) + 5140 (Share access) |
| T1055 Process Injection | Sysmon | 8 (CreateRemoteThread), 10 (ProcessAccess) |
| T1218 LOLBins | Sysmon | 1 (Process Create with known LOLBin names) |

**Cloud log sources:**
| Technique | AWS Log | Azure Log |
|---|---|---|
| T1078 Valid Accounts | CloudTrail ConsoleLogin | Azure AD SigninLogs |
| T1190 Exploit Public App | WAF logs, ALB access logs | Application Gateway logs |
| T1537 Cloud Storage Exfil | S3 access logs, CloudTrail GetObject | Azure Storage audit logs |
| T1136.003 Cloud Account Create | CloudTrail CreateUser | Azure AD Audit logs |

### Phase 2: Sigma Rule Authoring

Sigma is the portable detection rule format — write once, translate to any SIEM.

**Sigma rule structure:**
```yaml
title: <Short descriptive title>
id: <UUID — generate with uuidgen>
status: experimental  # experimental / test / stable
description: <What this detects and why it matters>
references:
  - https://attack.mitre.org/techniques/T<id>/
  - <link to relevant report or blog>
author: <your name>
date: 2026-03-05
modified: 2026-03-05
tags:
  - attack.<tactic>  # e.g., attack.execution
  - attack.t<id>     # e.g., attack.t1059.001
logsource:
  category: process_creation  # or: network_connection, file_event, registry_event, etc.
  product: windows             # windows / linux / macos / aws / azure / gcp
detection:
  selection:
    # Field conditions
    CommandLine|contains:
      - '-enc '
      - '-EncodedCommand'
      - '-e '
  filter_legitimate:
    # Exclude known-good processes
    ParentImage|endswith:
      - '\legitimate_tool.exe'
  condition: selection and not filter_legitimate
falsepositives:
  - <Known legitimate use cases>
level: high  # informational / low / medium / high / critical
```

### Phase 3: Example Detection Rules by Technique

**T1059.001 — PowerShell Encoded Command:**
```yaml
title: PowerShell Encoded Command Execution
id: e6ae4a1c-7c8f-4f0b-8b6e-9c3a7f2d1e0a
status: stable
description: Detects PowerShell execution with encoded command flag, often used to obfuscate malicious scripts.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: security-team
date: 2026-03-05
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
      - ' -e '
  filter_admin_tools:
    ParentImage|endswith:
      - '\mmc.exe'
      - '\sccm.exe'
  condition: selection and not filter_admin_tools
falsepositives:
  - Legitimate admin scripts (tune per environment)
  - SCCM deployment scripts
level: high
```

**T1003.001 — LSASS Memory Access (Credential Dumping):**
```yaml
title: LSASS Memory Access from Non-System Process
id: a7bc3e5f-1d2e-4a8c-9f3b-6e0c2d7a1b5f
status: stable
description: Detects process accessing LSASS memory, indicative of credential dumping via Mimikatz or similar tools.
references:
  - https://attack.mitre.org/techniques/T1003/001/
author: security-team
date: 2026-03-05
tags:
  - attack.credential_access
  - attack.t1003.001
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
      - '0x147a'
      - '0x1fffff'
  filter_system:
    SourceImage|startswith:
      - 'C:\Windows\system32\'
      - 'C:\Windows\SysWOW64\'
    SourceImage|endswith:
      - '\svchost.exe'
      - '\csrss.exe'
      - '\wininit.exe'
      - '\lsass.exe'
  filter_security_tools:
    SourceImage|contains:
      - 'CrowdStrike'
      - 'Defender'
      - 'MsMpEng'
  condition: selection and not filter_system and not filter_security_tools
falsepositives:
  - Security software (EDR, AV) accessing LSASS
level: critical
```

**T1053.005 — Scheduled Task Creation:**
```yaml
title: Suspicious Scheduled Task Creation
id: f2c8d3a7-4b1e-5c9f-0a6d-3e2b7c4f1d8a
status: stable
description: Detects scheduled task creation with suspicious naming patterns or from unusual parent processes.
references:
  - https://attack.mitre.org/techniques/T1053/005/
author: security-team
date: 2026-03-05
tags:
  - attack.persistence
  - attack.t1053.005
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4698
    TaskName|contains:
      - 'update'
      - 'maintenance'
      - 'windows'
  filter_legitimate_tasks:
    TaskContent|contains:
      - 'C:\Windows\System32\'
      - 'C:\Program Files\'
  condition: selection and not filter_legitimate_tasks
falsepositives:
  - Legitimate software updates with generic task names
level: medium
```

**T1547.001 — Registry Run Key Persistence:**
```yaml
title: Registry Run Key Modification for Persistence
id: d9e2f1a3-7c4b-6e0d-8a5f-2b1c3e7d4f9a
status: stable
description: Detects modifications to common autostart registry keys used for persistence.
references:
  - https://attack.mitre.org/techniques/T1547/001/
author: security-team
date: 2026-03-05
tags:
  - attack.persistence
  - attack.t1547.001
logsource:
  product: windows
  category: registry_event
  definition: 'Requires Sysmon EventID 13 (RegistryEvent: Value Set)'
detection:
  selection:
    EventType: SetValue
    TargetObject|contains:
      - '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
      - '\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
      - '\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  filter_legitimate:
    Image|startswith: 'C:\Windows\'
    Image|endswith:
      - '\msiexec.exe'
      - '\regsvr32.exe'
  condition: selection and not filter_legitimate
falsepositives:
  - Software installation via legitimate MSI installers
level: medium
```

### Phase 4: SIEM-Specific Translation

**Sigma → Splunk SPL (using sigma tool):**
```bash
# Install sigmac
pip install sigmatools

# Convert to Splunk
sigma convert -t splunk -p splunk-all -r rules/
sigma convert -t splunk rules/proc_creation_win_powershell_enc_cmd.yml

# Output:
# index=* EventCode=4688 (CommandLine="* -enc *" OR CommandLine="* -EncodedCommand *")
# NOT ParentImage="*\\mmc.exe" NOT ParentImage="*\\sccm.exe"
# | table _time host CommandLine ParentImage User
```

**Direct Splunk SPL for T1059.001:**
```splunk
index=windows EventCode=4688
  CommandLine IN ("* -enc *", "* -EncodedCommand *", "* -e *")
  Image="*\\powershell.exe"
NOT ParentImage IN ("*\\mmc.exe", "*\\sccm.exe", "*\\ccmexec.exe")
| eval risk_score=case(
    match(CommandLine, "-enc"), 80,
    match(CommandLine, "-EncodedCommand"), 85,
    true(), 70)
| table _time, host, User, Image, ParentImage, CommandLine, risk_score
| sort -risk_score
```

**KQL for Microsoft Sentinel (T1003.001 LSASS):**
```kql
SecurityEvent
| where EventID == 4656
| where ObjectName endswith "\\lsass.exe"
| where AccessMask in ("0x1010", "0x1410", "0x147a", "0x1fffff")
| where SubjectAccount !in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
| project TimeGenerated, Computer, SubjectAccount, ProcessName, ObjectName, AccessMask
| order by TimeGenerated desc
```

**Elastic EQL (T1053.005 Scheduled Task):**
```eql
any where event.provider == "Microsoft-Windows-Security-Auditing"
  and event.code == "4698"
  and not winlog.event_data.SubjectUserName in ("SYSTEM", "LOCAL SERVICE")
  and winlog.event_data.TaskName regex~ ".*(update|helper|maintenance).*"
```

### Phase 5: Detection Coverage Scoring

```python
#!/usr/bin/env python3
"""Score detection coverage against a list of ATT&CK techniques."""

# Define your techniques and their detection status
coverage = {
    "T1059.001": {"name": "PowerShell", "status": "covered", "rule": "SIG-001"},
    "T1003.001": {"name": "LSASS Memory", "status": "covered", "rule": "SIG-002"},
    "T1053.005": {"name": "Scheduled Task", "status": "partial", "rule": "SIG-003"},
    "T1021.002": {"name": "SMB Admin Shares", "status": "gap", "rule": None},
    "T1560":     {"name": "Archive Collected Data", "status": "gap", "rule": None},
    "T1071.001": {"name": "Web Protocols (C2)", "status": "partial", "rule": "SIG-004"},
    "T1078":     {"name": "Valid Accounts", "status": "covered", "rule": "SIG-005"},
    "T1547.001": {"name": "Registry Run Keys", "status": "covered", "rule": "SIG-006"},
}

covered  = sum(1 for v in coverage.values() if v["status"] == "covered")
partial  = sum(1 for v in coverage.values() if v["status"] == "partial")
gaps     = sum(1 for v in coverage.values() if v["status"] == "gap")
total    = len(coverage)

print(f"Coverage: {covered}/{total} fully covered ({covered/total*100:.0f}%)")
print(f"Partial:  {partial}/{total}")
print(f"Gaps:     {gaps}/{total}")
print("\nPriority gaps:")
for tid, v in coverage.items():
    if v["status"] == "gap":
        print(f"  {tid}: {v['name']}")
```

## Best Practices

- ✅ Always include `tags` mapping to ATT&CK tactic and technique IDs — this enables automated coverage reporting
- ✅ Test rules against both true positive (real attack sample) and false positive (production baseline) data before deploying
- ✅ Version control all rules in a Git repository — treat detection rules like code
- ✅ Use Sigma as the master format and translate to SIEM-specific queries via tooling
- ✅ Set `status: experimental` until a rule has been tuned in production for at least 2 weeks
- ❌ Don't deploy rules without false positive testing — alert fatigue kills detection programs
- ❌ Don't use overly broad conditions like `CommandLine contains "powershell"` without context
- ❌ Don't hardcode SIEM-specific syntax in the canonical rule — use Sigma for portability

## Common Pitfalls

- **Problem:** Rule generates too many false positives from IT admin activity
  **Solution:** Add filter conditions for known admin hosts, service accounts, and scheduled tooling; tune `level` to `informational` until filters are complete

- **Problem:** Sigma conversion output doesn't work in target SIEM
  **Solution:** Check the sigma tool version and backend; some fields require mapping — use `--config` with a field mapping file for your SIEM's schema

- **Problem:** No logs available for the technique's required log source
  **Solution:** Enable the required logging first (Sysmon deployment, PowerShell logging GPO, CloudTrail API logging) before the rule will fire

## Limitations

- Rules require the underlying log sources to be enabled and forwarded to your SIEM — detection coverage is only as good as log coverage
- Sigma converter tooling has varying quality per backend; manual validation against target SIEM is always recommended
- Advanced attackers may evade specific rule patterns — defense in depth requires multiple overlapping detections per technique

## Related Skills

- `@mitre-attck-mapper` — Identifies which techniques need detection rules
- `@purple-team-exercise` — Validates rules by executing the technique and confirming detection
- `@security-scanning-security-sast` — Complementary static analysis for code-level detection
- `@find-bugs` — Manual code review to find logic that attackers might exploit
