---
name: adversary-emulation-plan
description: "Build structured adversary emulation plans from MITRE ATT&CK threat actor profiles (APT29, FIN7, Lazarus) for authorized purple team exercises."
category: security
risk: offensive
source: community
date_added: "2026-03-05"
---

# Adversary Emulation Plan

> ⚠️ **AUTHORIZED USE ONLY** — This skill contains offensive security techniques based on real threat actor TTPs. All emulation activities must be performed only in authorized environments with explicit written approval from system owners. Unauthorized use is illegal.

## Overview

A workflow for building structured adversary emulation plans based on real threat actor profiles from the MITRE ATT&CK Groups database. Unlike generic penetration testing, adversary emulation replicates the specific tools, techniques, and procedures (TTPs) used by named threat actors — helping organizations test their defenses against realistic, targeted attacks. Outputs include an ordered emulation sequence, tool substitution tables, detection validation checkpoints, and a structured debrief report.

## When to Use This Skill

- Use when planning a purple team exercise that needs realistic attacker behavior
- Use when an organization wants to test defenses against a specific threat actor (e.g., "how would we fare against APT29?")
- Use when validating that ATT&CK-mapped detection rules actually fire during realistic attack sequences
- Use when assessing an organization's readiness against threats from a specific industry vertical (e.g., financial sector threats like FIN7)

## Prerequisites

Before building an emulation plan, confirm:
- [ ] Written authorization from system owner and CISO
- [ ] Defined scope (systems, accounts, network segments in/out of scope)
- [ ] Emergency rollback procedure documented
- [ ] Blue team has been notified that an exercise is happening (or you're doing a "blind" test — document this explicitly)
- [ ] Rules of engagement: is credential harvesting allowed? lateral movement? exfiltration simulation?

## How It Works

### Phase 1: Threat Actor Profile Selection

Choose a threat actor relevant to the organization's industry and threat landscape.

**Reference: MITRE ATT&CK Groups** — https://attack.mitre.org/groups/

```
Financial sector targets:
  FIN7  (G0046) — Point-of-sale, financial fraud, ransomware
  FIN8  (G0061) — Retail, hospitality, financial
  Carbanak (G0008) — Banking trojans

Government/espionage targets:
  APT29 / Cozy Bear (G0016) — Nation-state, US government, think tanks
  APT28 / Fancy Bear (G0007) — Military, government, election interference
  Lazarus Group (G0032) — Financial theft, cryptocurrency, espionage

Healthcare/pharma:
  APT41 (G0096) — Dual espionage and financial crime
  Hades (G0119) — Healthcare ransomware

Technology/IP theft:
  APT10 (G0045) — MSPs, cloud providers
  APT41 (G0096) — Software supply chain
```

### Phase 2: TTP Extraction from ATT&CK Group Profile

Extract and prioritize the threat actor's techniques.

**Example: APT29 / Cozy Bear TTP Inventory**
```markdown
## APT29 Emulation TTP Inventory

Source: https://attack.mitre.org/groups/G0016/

### Phase 1: Initial Access
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1566.001 | Spearphishing Attachment | .doc/.pdf with macro or exploit |
| High | T1078 | Valid Accounts | Stolen credentials for VPN/cloud |
| Medium | T1195.002 | Supply Chain: Software | Trojanized software packages |

### Phase 2: Execution
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1059.001 | PowerShell | Encoded PS, AMSI bypass |
| High | T1059.005 | VBScript/Visual Basic | In Office macro context |
| Medium | T1204.002 | Malicious File | User opens document |

### Phase 3: Persistence
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1547.001 | Registry Run Keys | LNK and Run key persistence |
| High | T1543.003 | Windows Service | WELLMESS/GOLDMAX service install |
| Medium | T1053.005 | Scheduled Task | Recurring task for implant |

### Phase 4: Defense Evasion
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1027 | Obfuscated Files | Encrypted/encoded payloads |
| High | T1036 | Masquerading | Using legitimate process names |
| High | T1218.010 | Regsvr32 | LOLBin proxy execution |
| Medium | T1070.001 | Clear Event Logs | Clearing Windows event logs |

### Phase 5: Credential Access
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1003.001 | LSASS Memory | Mimikatz/custom dumper |
| Medium | T1555 | Credentials from Browser | Chrome/Firefox password stores |

### Phase 6: Lateral Movement
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1021.002 | SMB Admin Shares | PsExec / WMI |
| High | T1550.002 | Pass the Hash | NTLM relay |
| Medium | T1563.002 | RDP Session Hijacking | tscon.exe abuse |

### Phase 7: Collection & Exfiltration
| Priority | Technique | Sub-technique | Description |
|---|---|---|---|
| High | T1074 | Data Staged | Aggregating files before exfil |
| High | T1041 | Exfil over C2 | HTTPS-based exfiltration |
| Medium | T1567 | Exfil to Cloud Storage | OneDrive/Dropbox abuse |
```

### Phase 3: Tool Substitution Table

Replace real APT tools with authorized testing equivalents. This ensures the behavior matches without deploying actual malware.

```markdown
## APT29 Tool Substitution Table

| Real APT Tool | ATT&CK Technique | Safe Testing Equivalent | Notes |
|---|---|---|---|
| WELLMESS | T1071.001 C2 | Cobalt Strike Beacon (if licensed) | HTTPS C2 beacon |
| GOLDMAX | T1543.003 Service | Metasploit service payload | Persistence via service |
| Mimikatz | T1003.001 LSASS | Mimikatz in authorized test | Always authorized, document use |
| Custom loader | T1027 Obfuscation | msfvenom obfuscated payload | Encoding, not real malware |
| PsExec (copy) | T1021.002 SMB | Sysinternals PsExec | Legitimate tool, same behavior |
| Custom spearphish | T1566.001 | GoPhish + benign attachment | No actual malware dropped |
| regsvr32.exe | T1218.010 LOLBin | System-native regsvr32 | Same binary, benign payload |
```

### Phase 4: Emulation Sequence (Step-by-Step)

Order steps to match realistic attack progression.

```markdown
## APT29 Emulation Execution Plan

**Exercise ID:** EMUL-<date>-APT29
**Scope:** Corporate LAN 10.0.1.0/24, Domain: corp.example.com
**Duration:** 8 hours
**Red Cell Lead:** <name>
**Blue Cell Lead:** <name>

---

### Step 1 — Initial Access via Phishing (T1566.001)
**Time:** 09:00
**Action:** Send GoPhish email to 5 targeted accounts with benign macro document
**Expected behavior:** User opens document, macro executes, "implant" phones home
**Detection checkpoint:** ☐ Email security alert? ☐ Proxy log shows outbound? ☐ EDR alert?
**Success criteria:** At least 1 account "clicks" (simulated); C2 beacon established

---

### Step 2 — PowerShell Encoded Execution (T1059.001)
**Time:** 09:15 (after C2 established)
**Action:** Execute: `powershell.exe -enc <base64_benign_command>`
**Expected behavior:** PS launches with encoded args
**Detection checkpoint:** ☐ PowerShell Module Log? ☐ ScriptBlock Log? ☐ SIEM alert?
**Success criteria:** Command executes; verify if detected

---

### Step 3 — Persistence via Registry Run Key (T1547.001)
**Time:** 09:20
**Action:** `reg add HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v TestPersist /t REG_SZ /d "powershell.exe -enc <benign>" /f`
**Expected behavior:** Registry key created in Run path
**Detection checkpoint:** ☐ Sysmon Event 13? ☐ SIEM rule fires?
**Success criteria:** Key created; verify detection

---

### Step 4 — Credential Dumping (T1003.001)
**Time:** 09:30 (if authorized by ROE)
**Action:** Execute Mimikatz sekurlsa::logonpasswords on test workstation
**Expected behavior:** LSASS memory access, credential extraction
**Detection checkpoint:** ☐ Sysmon Event 10 (ProcessAccess)? ☐ EDR blocks? ☐ SIEM alert?
**Success criteria:** Attempt made; document if blocked/detected/missed

---

### Step 5 — Lateral Movement via Pass-the-Hash (T1550.002)
**Time:** 09:45
**Action:** Use captured hash with CrackMapExec: `cme smb <target> -u Administrator -H <hash>`
**Expected behavior:** Successful authentication with NTLM hash
**Detection checkpoint:** ☐ Event 4624 Type 3? ☐ Unusual account access alert?
**Success criteria:** Authentication succeeds to in-scope target

---

### Step 6 — Data Staging and Simulated Exfiltration (T1074, T1041)
**Time:** 10:00
**Action:** Archive dummy files: `Compress-Archive -Path C:\Users\* -Destination C:\Users\Public\data.zip`
         Simulate exfil: HTTPS POST to authorized test C2
**Expected behavior:** Archive created, outbound HTTPS traffic
**Detection checkpoint:** ☐ DLP alert? ☐ UEBA anomaly? ☐ CASB alert?
**Success criteria:** Archive created; exfil attempt logged

---

### Step 7 — Cleanup
**Time:** 10:30
**Action:**
  - Delete registry persistence key
  - Remove all dropped files from scope systems
  - Terminate C2 connections
  - Verify all test artifacts removed
```

### Phase 5: Detection Validation Scorecard

Record detection results in real time during the exercise.

```markdown
## Detection Scorecard

| Step | Technique | Expected Detection | Detected? | Analyst Notes |
|---|---|---|---|---|
| 1 | T1566.001 | Email security + proxy | ✅ Yes | Email flagged, proxy logged C2 |
| 2 | T1059.001 | SIEM PowerShell rule | ⚠️ Partial | Logged but no alert generated |
| 3 | T1547.001 | Sysmon Event 13 rule | ❌ No | Rule exists but not tuned for HKCU |
| 4 | T1003.001 | EDR + SIEM | ✅ Blocked | CrowdStrike blocked execution |
| 5 | T1550.002 | Event 4624 Type 3 alert | ❌ No | No detection — gap identified |
| 6 | T1074, T1041 | DLP, UEBA | ⚠️ Partial | Archive seen; exfil not alerted |

**Overall detection rate: 2/6 fully detected (33%)**
**Blocked: 1/6**
**Gaps identified: 3 techniques**
```

### Phase 6: Debrief Report Template

```markdown
# Adversary Emulation Report — APT29
**Exercise Date:** 2026-03-05
**Scope:** Corporate LAN — 10.0.1.0/24
**Duration:** 09:00–11:00 UTC

## Executive Summary
The organization detected [2 of 6] emulated APT29 techniques. Critical gaps were found in lateral movement detection (Pass-the-Hash) and data staging. The EDR successfully blocked credential dumping.

## Emulation Results Summary
[Detection Scorecard table from Phase 5]

## Critical Findings

### GAP-001: Pass-the-Hash Lateral Movement Undetected (T1550.002)
**Risk:** High — APT29 uses this extensively for lateral movement
**Impact:** Attacker can move undetected across the network with compromised credentials
**Remediation:** Enable Event ID 4624 Type 3 correlation with admin share access; deploy NTLM relay detection rule (Sigma: `attack.t1550.002`)

### GAP-002: Registry Persistence Not Alerting (T1547.001)
**Risk:** Medium — Persistence mechanisms survive reboots
**Remediation:** Tune Sysmon Event 13 filter to cover HKCU Run keys; create SIEM alert

## Recommendations (Prioritized)
1. **Immediate:** Deploy NTLM relay detection rule
2. **30 days:** Fix PowerShell detection rule to alert (not just log)
3. **60 days:** Tune registry persistence detection for HKCU scope
4. **90 days:** Evaluate UEBA for lateral movement baselining

## Next Exercise Recommendation
Focus next exercise on APT29's cloud-specific TTPs (T1078 Valid Accounts in Azure, T1537 Cloud Storage exfiltration).
```

## Best Practices

- ✅ Always define explicit rules of engagement before starting — scope creep mid-exercise causes confusion
- ✅ Use tool substitutions that match the behavioral signature without deploying real malware
- ✅ Run a pre-exercise table-top to align red and blue cell expectations
- ✅ Record every action with timestamps — detection validation requires knowing exactly when attacks occurred
- ✅ Prioritize TTPs by threat actor frequency data from ATT&CK — don't emulate rare techniques first
- ❌ Don't skip cleanup — leaving test artifacts on production systems defeats the purpose and creates real risk
- ❌ Don't treat "blocked by EDR" as a full success — emulate the technique from a direction the EDR might miss
- ❌ Don't run blind exercises without an emergency contact for the blue team — safety first

## Limitations

- Emulation fidelity is limited by authorized tool equivalents — some APT tool behaviors can't be fully replicated safely
- This skill covers planning; active exploitation requires `@active-directory-attacks`, `@network-penetration-testing`, and other offensive skills
- Nation-state APT tools (WELLMESS, SUNBURST, etc.) cannot be deployed in emulation — use behavior-equivalent substitutes only

## Related Skills

- `@purple-team-exercise` — Coordinate execution of this plan with real-time blue team validation
- `@mitre-attck-mapper` — Map exercise results back to ATT&CK for gap analysis
- `@mitre-attck-detection-rules` — Build detection rules for gaps found during emulation
- `@red-team-tactics` — General red team principles and ATT&CK attack lifecycle
