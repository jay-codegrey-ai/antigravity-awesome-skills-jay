---
name: mitre-attck-mapper
description: "Map observed attacker behaviors, IOCs, and forensic evidence to MITRE ATT&CK technique IDs. Outputs TTP reports, Navigator layers, and detection gap analysis."
category: security
risk: safe
source: community
date_added: "2026-03-05"
---

# MITRE ATT&CK Mapper

## Overview

A structured workflow for mapping observed attacker behaviors, forensic evidence, incident artifacts, and IOCs to specific MITRE ATT&CK technique IDs (T1xxx). Produces structured TTP reports, ATT&CK Navigator layer JSON files for visualization, and detection gap analysis to guide defensive investments. Used by blue teams, threat intelligence analysts, and purple team coordinators.

## When to Use This Skill

- Use after an incident to map attacker TTPs to ATT&CK for structured reporting
- Use when analyzing threat intelligence reports to extract and catalog technique coverage
- Use when assessing detection coverage gaps across the ATT&CK matrix
- Use when preparing purple team exercises and needing a prioritized technique list
- Use when writing threat intelligence reports for stakeholders or information sharing (STIX/TAXII)

## How It Works

### Phase 1: Evidence Collection

Gather all available indicators before mapping.

```
Input sources:
  ☐ Incident response findings (logs, forensic artifacts, IOCs)
  ☐ EDR/SIEM alerts with process/command line data
  ☐ Network captures and flow data
  ☐ Malware analysis reports
  ☐ Threat intel feeds (STIX bundles, CTI reports)
  ☐ Red team findings from penetration test reports
```

Organize evidence by observable type:
```
PROCESS EVENTS:
  - Process name, path, command line, parent process
  - User context (SYSTEM, domain account, local user)
  - Timing

NETWORK EVENTS:
  - Destination IP/domain, port, protocol
  - User-Agent strings
  - DNS queries, data volumes

FILE EVENTS:
  - New files created (path, extension, hash)
  - File modifications (especially executables, scripts, startup dirs)
  - Deleted files

REGISTRY EVENTS (Windows):
  - Modified keys (especially Run keys, services, WMI)

AUTHENTICATION EVENTS:
  - Logon types, source IPs, account names
  - Failed logons followed by success
  - LSASS access events
```

### Phase 2: Tactic → Technique Mapping

Map each observable to an ATT&CK tactic first, then drill to technique.

**ATT&CK Tactics (Enterprise):**
| # | Tactic | Description |
|---|---|---|
| TA0001 | Reconnaissance | Information gathering before attack |
| TA0002 | Resource Development | Building capabilities and infrastructure |
| TA0003 | Initial Access | Entry into the target environment |
| TA0004 | Execution | Running malicious code |
| TA0005 | Persistence | Maintaining foothold across restarts |
| TA0006 | Privilege Escalation | Gaining higher-level permissions |
| TA0007 | Defense Evasion | Avoiding detection |
| TA0008 | Credential Access | Stealing credentials |
| TA0009 | Discovery | Enumerating environment |
| TA0010 | Lateral Movement | Moving through the environment |
| TA0011 | Collection | Gathering data of interest |
| TA0040 | Impact | Disrupting or destroying systems |
| TA0042 | Command and Control | Communicating with compromised systems |
| TA0043 | Exfiltration | Stealing data |

**High-frequency technique reference:**
```
INITIAL ACCESS:
  T1566.001 Phishing: Spearphishing Attachment
  T1566.002 Phishing: Spearphishing Link
  T1190     Exploit Public-Facing Application
  T1078     Valid Accounts

EXECUTION:
  T1059.001 Command and Scripting: PowerShell
  T1059.003 Command and Scripting: Windows Command Shell
  T1059.007 Command and Scripting: JavaScript
  T1204.002 User Execution: Malicious File

PERSISTENCE:
  T1547.001 Boot or Logon Autostart: Registry Run Keys
  T1053.005 Scheduled Task/Job: Scheduled Task
  T1543.003 Create or Modify System Process: Windows Service
  T1078     Valid Accounts

PRIVILEGE ESCALATION:
  T1068     Exploitation for Privilege Escalation
  T1055     Process Injection
  T1134     Access Token Manipulation

DEFENSE EVASION:
  T1027     Obfuscated Files or Information
  T1036     Masquerading
  T1070.001 Indicator Removal: Clear Windows Event Logs
  T1055     Process Injection
  T1218     System Binary Proxy Execution (LOLBins)

CREDENTIAL ACCESS:
  T1003.001 OS Credential Dumping: LSASS Memory
  T1003.003 OS Credential Dumping: NTDS
  T1110     Brute Force
  T1552     Unsecured Credentials

DISCOVERY:
  T1069     Permission Groups Discovery
  T1082     System Information Discovery
  T1083     File and Directory Discovery
  T1135     Network Share Discovery
  T1046     Network Service Discovery

LATERAL MOVEMENT:
  T1021.002 Remote Services: SMB/Windows Admin Shares
  T1021.006 Remote Services: Windows Remote Management
  T1550.002 Use Alternate Authentication Material: Pass the Hash
  T1563.002 Remote Service Session Hijacking: RDP Hijacking

COLLECTION:
  T1560     Archive Collected Data
  T1074     Data Staged
  T1005     Data from Local System

COMMAND AND CONTROL:
  T1071.001 Application Layer Protocol: Web Protocols (HTTP/S)
  T1105     Ingress Tool Transfer
  T1573     Encrypted Channel
  T1102     Web Service (as C2)

EXFILTRATION:
  T1041     Exfiltration Over C2 Channel
  T1048     Exfiltration Over Alternative Protocol
  T1567.002 Exfiltration Over Web Service: Exfiltration to Cloud Storage

IMPACT:
  T1486     Data Encrypted for Impact (Ransomware)
  T1490     Inhibit System Recovery
  T1485     Data Destruction
```

### Phase 3: Build TTP Inventory

For each observed behavior, record:

```markdown
## TTP Inventory — Incident INC-<ID>

| # | Observation | Tactic | Technique ID | Technique Name | Confidence | Evidence |
|---|---|---|---|---|---|---|
| 1 | powershell.exe -enc <base64> | Execution | T1059.001 | PowerShell | High | Event ID 4688 log |
| 2 | LSASS handle opened by non-system process | Credential Access | T1003.001 | LSASS Memory | High | Sysmon Event ID 10 |
| 3 | New scheduled task: "Windows Update Helper" | Persistence | T1053.005 | Scheduled Task | High | Event ID 4698 |
| 4 | Lateral movement via admin share \\HOST\C$ | Lateral Movement | T1021.002 | SMB/Windows Admin Shares | High | Network flow + Event ID 4624 Type 3 |
| 5 | Data archived to C:\Users\Public\data.zip | Collection | T1560 | Archive Collected Data | Medium | File system audit log |
| 6 | DNS queries to *.dynamic-dns.net every 60s | C2 | T1071.001 | Web Protocols | High | DNS logs beaconing pattern |
```

**Confidence levels:**
- **High**: Direct technical evidence (logs, artifacts, hashes)
- **Medium**: Circumstantial evidence (behavioral patterns, partial artifacts)
- **Low**: Inferred from context (known threat actor attribution)

### Phase 4: ATT&CK Navigator Layer JSON

Generate a layer file to visualize coverage in ATT&CK Navigator (https://mitre-attack.github.io/attack-navigator/).

```python
#!/usr/bin/env python3
"""Generate ATT&CK Navigator layer from TTP inventory."""
import json

ttps = [
    {"technique_id": "T1059.001", "confidence": "High", "score": 3},
    {"technique_id": "T1003.001", "confidence": "High", "score": 3},
    {"technique_id": "T1053.005", "confidence": "High", "score": 3},
    {"technique_id": "T1021.002", "confidence": "High", "score": 3},
    {"technique_id": "T1560",     "confidence": "Medium", "score": 2},
    {"technique_id": "T1071.001", "confidence": "High", "score": 3},
]

techniques = []
for ttp in ttps:
    techniques.append({
        "techniqueID": ttp["technique_id"],
        "score": ttp["score"],
        "comment": f"Confidence: {ttp['confidence']}",
        "enabled": True,
        "metadata": [],
        "showSubtechniques": True
    })

layer = {
    "name": "Incident INC-<ID> TTPs",
    "versions": {"attack": "14", "navigator": "4.9.5", "layer": "4.5"},
    "domain": "enterprise-attack",
    "description": "ATT&CK techniques observed during incident INC-<ID>",
    "filters": {"platforms": ["Windows", "Linux", "macOS"]},
    "sorting": 0,
    "layout": {"layout": "side", "showID": True, "showName": True},
    "hideDisabled": False,
    "techniques": techniques,
    "gradient": {
        "colors": ["#ffffff", "#ff6666"],
        "minValue": 0,
        "maxValue": 3
    },
    "legendItems": [
        {"label": "Low Confidence", "color": "#ffcccc"},
        {"label": "High Confidence", "color": "#ff6666"}
    ]
}

with open("incident_layer.json", "w") as f:
    json.dump(layer, f, indent=2)
print("Layer saved to incident_layer.json")
print("Upload to: https://mitre-attack.github.io/attack-navigator/")
```

### Phase 5: Detection Gap Analysis

Identify which mapped techniques lack detection coverage.

```markdown
## Detection Coverage Analysis

| Technique | Technique Name | Detection Source | Covered? |
|---|---|---|---|
| T1059.001 | PowerShell | Sysmon + SIEM Rule SYS-001 | ✅ Yes |
| T1003.001 | LSASS Memory | EDR (CrowdStrike) | ✅ Yes |
| T1053.005 | Scheduled Task | Event ID 4698 alert | ✅ Yes |
| T1021.002 | SMB Admin Shares | Firewall log only — no alert | ❌ No |
| T1560     | Archive Collected Data | No monitoring | ❌ No |
| T1071.001 | Web Protocols (C2) | DNS anomaly detection | ⚠️ Partial |

### Coverage Score: 3/6 techniques (50%)

### Gap Remediation Priorities
1. **T1021.002** — Add SIEM rule for remote admin share access (Event ID 4624 Type 3 + share access)
2. **T1560** — Alert on archive creation in user-writable directories (Sysmon FileCreate)
3. **T1071.001** — Improve C2 detection with JA3/JA3S TLS fingerprinting + beacon interval detection
```

### Phase 6: STIX-Formatted TTP Report

```json
{
  "type": "bundle",
  "id": "bundle--<uuid>",
  "objects": [
    {
      "type": "intrusion-set",
      "id": "intrusion-set--<uuid>",
      "name": "INC-<ID> Threat Actor",
      "description": "Threat actor observed during incident INC-<ID>"
    },
    {
      "type": "attack-pattern",
      "id": "attack-pattern--<uuid>",
      "name": "PowerShell",
      "external_references": [
        {
          "source_name": "mitre-attack",
          "external_id": "T1059.001",
          "url": "https://attack.mitre.org/techniques/T1059/001"
        }
      ]
    },
    {
      "type": "relationship",
      "id": "relationship--<uuid>",
      "relationship_type": "uses",
      "source_ref": "intrusion-set--<uuid>",
      "target_ref": "attack-pattern--<uuid>"
    }
  ]
}
```

## Best Practices

- ✅ Map to the most specific sub-technique available (T1059.001, not T1059)
- ✅ Record confidence level for every mapping — low-confidence attribution should influence how much you invest in related detections
- ✅ Save Navigator layers — they show technique coverage trends over multiple incidents
- ✅ Share TTP reports in STIX format for threat intel sharing via TAXII or MISP
- ❌ Don't over-map — only record techniques with actual evidence, not hypothetical paths
- ❌ Don't skip the gap analysis — the mapping is only useful if it drives detection improvements
- ❌ Don't mix ATT&CK versions in a single layer — pin to a specific version

## Common Pitfalls

- **Problem:** Multiple techniques could apply to a single observation
  **Solution:** Record all that apply — a single behavior can reflect multiple techniques (e.g., PowerShell execution is both T1059.001 and potentially T1218 if via a LOLBin)

- **Problem:** Technique IDs from old reports don't match current ATT&CK version
  **Solution:** Use the ATT&CK changelog at https://attack.mitre.org/resources/updates/ to find renamed or merged techniques

## Limitations

- Mapping accuracy depends on log and artifact quality — sparse logs produce low-confidence mappings
- Attribution to specific threat actor groups (ATT&CK Groups) requires corroborating threat intel, not just TTP overlap
- This skill produces documentation only; detection rule implementation is covered by `@mitre-attck-detection-rules`

## Related Skills

- `@mitre-attck-detection-rules` — Build detection rules for techniques identified here
- `@incident-response-playbook` — The upstream source of artifacts that feed this skill
- `@adversary-emulation-plan` — Use mapped TTPs to design realistic emulation exercises
- `@purple-team-exercise` — Use this layer as the starting point for purple team technique selection
- `@red-team-tactics` — Reference for ATT&CK-aligned offensive techniques
