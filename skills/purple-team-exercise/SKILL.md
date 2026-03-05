---
name: purple-team-exercise
description: "Coordinate red/blue team exercises using ATT&CK as shared language — step-announce-wait protocol, live detection scorecards, and after-action reporting."
category: security
risk: offensive
source: community
date_added: "2026-03-05"
---

# Purple Team Exercise

> ⚠️ **AUTHORIZED USE ONLY** — Purple team exercises involve executing real offensive techniques against production-equivalent systems. All activities require explicit written authorization from system owners. Ensure a defined scope, rules of engagement, and emergency rollback procedures are in place before starting.

## Overview

Purple team exercises bring red and blue teams together to collaboratively test and validate detection and response capabilities using MITRE ATT&CK as a common language. Unlike a traditional red team engagement (where blue is kept in the dark), purple team exercises use a **step-announce-wait protocol**: the red cell announces each technique before executing it, giving the blue cell a chance to detect it without prior knowledge of the specific trigger. This produces measurable detection coverage improvements with each exercise.

## When to Use This Skill

- Use when you want to validate that existing SIEM/EDR detections actually fire for specific ATT&CK techniques
- Use when onboarding a new detection tool and needing to verify it catches known techniques
- Use after deploying new detection rules (from `@mitre-attck-detection-rules`) to confirm they work in production
- Use when a post-incident gap analysis identifies techniques that weren't detected during a real attack
- Use when conducting a structured purple team program with recurring exercises against the ATT&CK matrix

## How It Works

### Phase 1: Exercise Planning

Define objectives, participants, and scope before any technical setup.

```markdown
## Purple Team Exercise Plan — PTX-<date>

**Objective:** Validate detection coverage for [tactic/technique set]
**Date/Time:** YYYY-MM-DD HH:MM UTC
**Duration:** [hours]
**Exercise type:** Collaborative (blue team aware) / Blind (blue team not pre-notified of timing)

### Participants
| Role | Name | Contact |
|---|---|---|
| Red Cell Lead | | |
| Blue Cell Lead | | |
| SIEM Engineer | | |
| EDR Admin | | |
| Exercise Coordinator | | |

### Scope
| Item | In Scope | Out of Scope |
|---|---|---|
| Systems | Windows workstations 10.0.1.10–20 | Domain controllers |
| Accounts | test_user1, test_user2 | Service accounts |
| Actions | Execution, persistence, lateral movement | DoS, data destruction |

### Rules of Engagement
- ☐ Credential harvesting permitted: Yes / No
- ☐ Lateral movement permitted: Yes / No
- ☐ Exfiltration simulation permitted: Yes / No
- ☐ Blue team pre-notified: Yes / No
- ☐ Emergency stop signal: [defined]

### Success Criteria
- Detect ≥70% of executed techniques
- All critical (CVSS ≥9) technique detections confirmed
- After-action report delivered within 48 hours
```

### Phase 2: Technique Selection & Prioritization

Select techniques from the ATT&CK matrix based on:
1. Threat actor relevance (from `@adversary-emulation-plan`)
2. Known detection gaps (from `@mitre-attck-mapper` gap analysis)
3. New detection rules just deployed (validation priority)

```markdown
## Technique Selection Matrix — PTX-<date>

Selection criteria scoring (1-5):
  - Threat relevance: How likely is this technique used against us?
  - Detection gap: Do we have low/no confidence in current detection?
  - Business risk: What is the blast radius if undetected?
  - Emulation complexity: How difficult is safe emulation?

| Technique | Name | Threat | Gap | Risk | Complexity | Score | Priority |
|---|---|---|---|---|---|---|---|
| T1059.001 | PowerShell | 5 | 3 | 4 | 2 | 14 | High |
| T1003.001 | LSASS Memory | 5 | 2 | 5 | 2 | 14 | High |
| T1021.002 | SMB Admin Shares | 4 | 5 | 4 | 2 | 15 | Critical |
| T1550.002 | Pass-the-Hash | 4 | 5 | 4 | 2 | 15 | Critical |
| T1547.001 | Registry Run Keys | 3 | 4 | 3 | 1 | 11 | Medium |
| T1053.005 | Scheduled Task | 3 | 4 | 3 | 1 | 11 | Medium |
```

### Phase 3: Step-Announce-Wait Protocol

This is the core purple team methodology. Each technique is executed in a structured sequence.

```
┌────────────────────────────────────────────────────────────┐
│               STEP-ANNOUNCE-WAIT CYCLE                     │
│                                                            │
│  Red Cell    → ANNOUNCE technique to be executed          │
│               (Tactic, Technique ID, target system)        │
│                                                            │
│  Blue Cell   → READY signal (monitoring confirmed)        │
│                                                            │
│  Red Cell    → EXECUTE technique                          │
│               (Exactly as announced — no surprises)        │
│                                                            │
│  Blue Cell   → CHECK for detection (60s window)          │
│               Logs, SIEM alerts, EDR telemetry            │
│                                                            │
│  Both Cells  → RECORD result on live scorecard           │
│                                                            │
│  Both Cells  → DISCUSS detection outcome                 │
│               (Why detected / why missed)                  │
│                                                            │
│  Coordinator → NEXT TECHNIQUE                            │
└────────────────────────────────────────────────────────────┘
```

**Communication template (Slack/Teams channel):**
```
[RED CELL - 09:15] ANNOUNCE
  Technique: T1059.001 — PowerShell Encoded Command
  Target: WORKSTATION-01 (10.0.1.10)
  Account: test_user1
  Action: powershell.exe -enc <base64_benign_script>
  ETA to execute: 2 minutes. Ready?

[BLUE CELL - 09:16] READY — monitoring PowerShell channel in SIEM

[RED CELL - 09:16] EXECUTING NOW

[RED CELL - 09:17] COMPLETE — command executed at 09:16:32 UTC

[BLUE CELL - 09:17] RESULT: ✅ DETECTED — SIEM alert "PowerShell Encoded Command" fired at 09:16:45 UTC
  Alert: SIG-PS-001 | Rule confidence: High | SOC ticket: INC-0041

[COORDINATOR - 09:17] Logged ✅. Moving to Step 4 — T1003.001
```

### Phase 4: Live Scorecard

Maintain the scorecard in real-time during the exercise.

```markdown
## Live Detection Scorecard — PTX-<date>

**Start time:** HH:MM UTC | **Operator:** <red cell lead>

| # | Time | Technique | Name | Target | Result | Detection Source | Notes |
|---|---|---|---|---|---|---|---|
| 1 | 09:16 | T1059.001 | PowerShell | WS-01 | ✅ Detected | SIEM SIG-PS-001 | Alert at +13s |
| 2 | 09:30 | T1003.001 | LSASS Memory | WS-01 | ✅ Blocked | CrowdStrike | Prevention, not just detection |
| 3 | 09:45 | T1021.002 | SMB Admin Shares | WS-02 | ❌ Missed | — | No rule for Type 3 logon + share |
| 4 | 10:00 | T1550.002 | Pass-the-Hash | WS-03 | ❌ Missed | — | PtH via CrackMapExec, no alert |
| 5 | 10:15 | T1547.001 | Registry Run Keys | WS-01 | ⚠️ Partial | Sysmon logged | Log exists, no alert triggered |
| 6 | 10:30 | T1053.005 | Scheduled Task | WS-02 | ✅ Detected | SIEM SIG-SCHTASK | Alert at +8s |

**Running Score: 3/6 detected (50%) | 1/6 blocked | 2/6 missed | 1/6 partial**
```

**Result legend:**
- ✅ **Detected** — Alert generated within 5 minutes of execution
- ✅ **Blocked** — EDR/security control prevented execution entirely
- ⚠️ **Partial** — Evidence in logs/telemetry but no alert fired
- ❌ **Missed** — No evidence of detection in logs or alerts
- ⏭️ **Skipped** — Technique not executed (scope, time, or risk constraint)

### Phase 5: Real-Time Gap Remediation

For each missed or partial detection during the exercise, the blue team can attempt to build a detection rule in real-time.

```bash
# During exercise — blue team creates a Sigma rule for missed T1021.002
# T1021.002: Remote services — SMB admin share access

# Check what logs were available
# Event ID 4624 Type 3 + Event ID 5140 within 60s window

# Splunk real-time search to validate
index=windows (EventCode=4624 Logon_Type=3) OR EventCode=5140
| stats count by ComputerName, Account_Name, Workstation_Name, Share_Name
| where count > 0
| head 20

# After confirming log availability, write Sigma rule
# → Delegate to @mitre-attck-detection-rules for full rule authoring

# Re-run the technique to validate the new detection:
# [RED CELL] Re-execute T1021.002 on WS-02
# [BLUE CELL] Confirm new query/alert fires
```

### Phase 6: After-Action Report

```markdown
# Purple Team Exercise After-Action Report

**Exercise ID:** PTX-<date>
**Date:** YYYY-MM-DD
**Duration:** Xh Xm
**Techniques Tested:** 6
**Participants:** <red cell>, <blue cell>

## Summary

| Metric | Value |
|---|---|
| Techniques tested | 6 |
| Fully detected | 3 (50%) |
| Blocked by controls | 1 (17%) |
| Partial (log, no alert) | 1 (17%) |
| Fully missed | 1 (17%) |

## Critical Gaps Found

### GAP-001: Pass-the-Hash Lateral Movement (T1550.002)
**Detection status:** ❌ Missed
**Root cause:** No SIEM rule correlating NTLM authentication with unusual source/target patterns
**ATT&CK coverage before exercise:** 0%
**Recommendation:** Deploy Sigma rule `win_pass_the_hash_event4624` and validate with re-run
**Owner:** <SIEM engineer> | **Deadline:** <date>

### GAP-002: SMB Lateral Movement (T1021.002)
**Detection status:** ❌ Missed
**Root cause:** Event 5140 (share access) not being forwarded to SIEM from all workstations
**Recommendation:** Enable Windows file share auditing (Audit Object Access GPO) and forward Event 5140
**Owner:** <SIEM engineer> | **Deadline:** <date>

## Wins

- T1003.001 (LSASS) blocked at prevention stage — not just detection
- T1059.001 (PowerShell) detected within 13 seconds — excellent coverage

## Trend Analysis

| Exercise | Techniques Tested | Detection Rate | Blocked Rate |
|---|---|---|---|
| PTX-2025-09 | 8 | 38% | 12% |
| PTX-2025-12 | 7 | 43% | 14% |
| PTX-2026-03 | 6 | 50% | 17% |

_Detection coverage improving +7% per quarter_

## Next Exercise Recommendations
1. Re-test GAP-001 and GAP-002 after remediation (verify fixes work)
2. Expand scope to cloud TTPs: T1078 (Valid Accounts in Azure), T1537 (Cloud Storage exfiltration)
3. Test T1190 (Exploit Public-Facing Application) against internet-exposed services

## Cleanup Verification
- [ ] All test artifacts removed from in-scope systems
- [ ] Test accounts locked or passwords rotated
- [ ] C2 infrastructure decommissioned
- [ ] Red cell report delivered and stored in secure vault
```

## Best Practices

- ✅ Use the step-announce-wait protocol — it transforms a red vs. blue adversarial dynamic into a learning partnership
- ✅ Record the exact timestamp of each action — detection window measurement is a key metric
- ✅ Include a blue team SIEM engineer in the exercise room — real-time rule creation during the exercise compounds value
- ✅ Repeat exercises over time and track detection rate trends — the goal is continuous improvement
- ✅ Always re-test after remediation to confirm the fix actually works
- ❌ Don't rush the detection window — give the blue team a full 5 minutes to check alerts before recording a miss
- ❌ Don't skip cleanup verification — test artifacts and accounts must be fully removed before the report is marked complete
- ❌ Don't use purple team exercises as a substitute for red team engagements — purple team validates known detections; red team finds the unknown gaps

## Common Pitfalls

- **Problem:** Blue team says "we would have caught that" without checking actual alerts
  **Solution:** Require evidence from the SIEM/EDR before marking detected — no evidence = missed

- **Problem:** Exercise runs long and important techniques are skipped
  **Solution:** Timebox each technique to 15–20 minutes; prioritize the scorecard in Phase 2 so critical techniques run first

- **Problem:** Red and blue teams disagree on what counts as "detected"
  **Solution:** Define detection criteria upfront: alert fired within 5 minutes = detected; logged but no alert = partial; no telemetry = missed

## Limitations

- Purple team exercises validate known detection logic — novel or zero-day techniques require traditional red team engagements
- Techniques against cloud environments (AWS, Azure) require additional log source setup not covered in this skill
- This skill covers exercise coordination; technique execution is covered by offensive skills (`@active-directory-attacks`, `@network-penetration-testing`, etc.)

## Related Skills

- `@adversary-emulation-plan` — Build the technique list and execution plan that feeds this exercise
- `@mitre-attck-detection-rules` — Create detection rules for gaps found during the exercise
- `@mitre-attck-mapper` — Document TTPs observed during the exercise in ATT&CK format
- `@incident-response-playbook` — Blue team playbook used during exercise response
