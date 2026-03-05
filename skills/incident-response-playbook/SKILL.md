---
name: incident-response-playbook
description: "Structured DFIR playbook covering triage, containment, evidence collection, timeline reconstruction, IOC extraction, and executive reporting."
category: security
risk: safe
source: community
date_added: "2026-03-05"
---

# Incident Response Playbook

## Overview

A structured Digital Forensics and Incident Response (DFIR) playbook that guides security analysts through the full incident lifecycle — from initial alert triage through containment, forensic evidence collection, root cause analysis, and executive reporting. All investigative steps are read-only and non-destructive by default; containment actions require explicit confirmation before execution.

## When to Use This Skill

- Use when a security alert, SOC ticket, or suspicious activity report needs investigation
- Use when a system is suspected of being compromised and you need a structured investigation approach
- Use when collecting and preserving forensic evidence before a system is decommissioned
- Use when writing an incident report or post-incident timeline for stakeholders

## How It Works

### Phase 1: Preparation & Initial Triage

Before touching any affected systems, establish context.

```bash
# Document the initial alert
echo "Incident ID: INC-$(date +%Y%m%d-%H%M)"
echo "Time of detection: $(date -u)"
echo "Source: <alert system>"
echo "Affected systems: <list>"
echo "Initial severity: High/Medium/Low"

# Verify system is still live
ping -c 3 <target-ip>
nmap -sV -p 22,80,443,3389 <target-ip>
```

Triage questions to answer immediately:
1. When was the anomaly first observed?
2. What systems/accounts are confirmed affected?
3. Is the attacker still present (active intrusion) or historical?
4. What is the potential impact (data exfiltration, ransomware, lateral movement)?
5. Is containment needed immediately or can investigation proceed?

**Severity Classification:**
| Level | Criteria |
|---|---|
| Critical | Active data exfiltration, ransomware, domain compromise |
| High | Confirmed malicious access, credential theft, lateral movement |
| Medium | Suspicious access, malware detected, policy violation |
| Low | Failed attack attempt, phishing email (no click), anomalous login |

### Phase 2: Evidence Preservation

Capture volatile evidence before containment actions erase it.

```bash
# === VOLATILE EVIDENCE (capture first) ===

# Running processes
ps auxf > /evidence/processes.txt
/proc/*/cmdline | xargs -0 echo > /evidence/cmdlines.txt

# Network connections
ss -tulpn > /evidence/network_connections.txt
netstat -ano > /evidence/netstat.txt
arp -a > /evidence/arp_cache.txt

# Logged-in users
who > /evidence/logged_in.txt
last -50 > /evidence/last_logins.txt
lastlog > /evidence/lastlog.txt

# Memory dump (Linux)
avml /evidence/memory.lime  # or use LiME kernel module
# Windows: use WinPmem or Magnet RAM Capture

# === NON-VOLATILE EVIDENCE ===

# Disk image (use only if system will be taken offline)
# dd if=/dev/sda bs=4M status=progress | gzip > /evidence/disk.img.gz
# dcfldd if=/dev/sda hash=sha256 hashlog=/evidence/disk.sha256 | gzip > disk.img.gz

# Hash all collected evidence
sha256sum /evidence/* > /evidence/SHA256SUMS.txt
```

**Evidence Chain of Custody Log:**
```
Collector: <analyst name>
Collection time: $(date -u)
System: <hostname> / <IP>
Storage location: <secure vault path>
Hash verification: SHA256 of each artifact
```

### Phase 3: Log Collection & Timeline Reconstruction

```bash
# === LINUX LOG COLLECTION ===
tar czf /evidence/logs.tar.gz \
  /var/log/auth.log \
  /var/log/syslog \
  /var/log/secure \
  /var/log/apache2/ \
  /var/log/nginx/ \
  /var/log/audit/ \
  /home/*/.bash_history

# Correlate auth events to build timeline
grep -E "(Failed|Accepted|Invalid)" /var/log/auth.log | \
  awk '{print $1,$2,$3,$9,$11}' | sort > /evidence/auth_timeline.txt

# === WINDOWS LOG COLLECTION ===
# Event IDs to collect:
# 4624 - Successful logon
# 4625 - Failed logon
# 4648 - Logon with explicit credentials
# 4672 - Special privileges assigned
# 4688 - Process creation
# 4698/4702 - Scheduled task created/modified
# 7045 - New service installed
wevtutil epl Security /evidence/Security.evtx
wevtutil epl System /evidence/System.evtx
wevtutil epl Application /evidence/Application.evtx

# === TIMELINE RECONSTRUCTION ===
# Using log2timeline/plaso
log2timeline.py /evidence/timeline.plaso /evidence/disk.img.gz
psort.py -z UTC -o l2tcsv /evidence/timeline.plaso > /evidence/timeline.csv

# Or using simple grep aggregation
grep "$(date +%Y-%m)" /var/log/auth.log /var/log/syslog | sort -k1,3 > /evidence/combined_timeline.txt
```

### Phase 4: IOC Extraction

Extract Indicators of Compromise for detection rule creation and threat intel sharing.

```bash
# Extract IPs from logs
grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' /evidence/*.txt | sort -u > /evidence/ioc_ips.txt

# Extract domains
grep -oE '[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' /evidence/*.txt | sort -u > /evidence/ioc_domains.txt

# Extract file hashes (from AV alerts or suspicious files)
md5sum /suspicious/*
sha256sum /suspicious/*

# Extract registry keys (Windows) — for persistence
reg export HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /evidence/run_keys.reg
reg export HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /evidence/run_keys_user.reg

# Scan for known malware signatures with YARA
yara -r /etc/yara/rules/ /suspicious/ > /evidence/yara_hits.txt
```

**IOC Report Template:**
```
## Incident IOCs — INC-<ID>

### Network Indicators
| Type | Value | Confidence | Context |
|---|---|---|---|
| IP | x.x.x.x | High | C2 server observed in netflow |
| Domain | evil.example.com | Medium | DNS query in logs |

### Host Indicators
| Type | Value | Confidence | Context |
|---|---|---|---|
| File hash (SHA256) | abc123... | High | Malicious binary dropped |
| File path | /tmp/.hidden/payload | High | Persistence mechanism |
| Registry key | HKCU\Run\updater | High | Persistence |
| Process name | svchost.exe (unusual path) | High | Masquerading |

### Behavioral Indicators
- Lateral movement via PsExec to hosts 10.0.0.5, 10.0.0.12
- Credential dumping via LSASS memory access
- Data staged in C:\Users\Public\ before exfiltration
```

### Phase 5: Containment & Eradication

> Confirm with stakeholders before executing containment — these actions affect system availability.

```bash
# === NETWORK CONTAINMENT ===
# Block malicious IPs at firewall
iptables -I INPUT -s <malicious-ip> -j DROP
iptables -I OUTPUT -d <malicious-ip> -j DROP

# Isolate compromised host (if needed)
# -- On managed switch: disable port
# -- In AWS: remove from VPC security group / attach restrictive SG
# -- In Azure: apply NSG deny-all rule

# === ACCOUNT CONTAINMENT ===
# Disable compromised accounts
passwd -l <username>
usermod -L <username>
# Windows: Disable-ADAccount -Identity <username>

# Reset passwords for affected accounts
# Force re-authentication for all active sessions
# Revoke API keys and service tokens exposed

# === MALWARE ERADICATION ===
# Remove persistence mechanisms found in Phase 4
rm -f /path/to/malicious/binary
crontab -l -u <user>  # Review and clean cron
systemctl disable <malicious-service>
```

### Phase 6: Recovery & Lessons Learned

```bash
# Validate containment — verify no remaining C2 communication
tcpdump -i eth0 -n dst <malicious-ip>

# Restore from clean backup (verify backup predates compromise)
# Validate restored system against known-good hash

# Post-restoration monitoring — 72-hour enhanced logging
rsyslog -D -f /etc/rsyslog.conf
auditd -l  # Confirm audit rules active
```

**After-Action Report Structure:**
```markdown
# Incident Report — INC-<ID>

## Executive Summary
[2-3 sentences: what happened, how we found it, what was affected]

## Timeline
| Time (UTC) | Event |
|---|---|
| 2026-03-01 09:00 | Initial compromise via phishing email |
| 2026-03-01 09:15 | Malware executed, C2 beacon established |
| ...

## Root Cause
[Technical description of initial access vector]

## Impact Assessment
- Systems affected: X
- Data potentially exfiltrated: Yes/No — [details]
- Business downtime: Xh Xm

## Response Actions Taken
[Bullet list of containment, eradication, recovery steps]

## Detection Gaps
[What monitoring/controls were missing that allowed this to go undetected]

## Recommendations
[Prioritized list with owners and deadlines]
```

## Best Practices

- ✅ Always capture volatile memory and network state before containment
- ✅ Maintain chain of custody documentation for all evidence
- ✅ Use write-blockers or read-only mounting for disk images
- ✅ Record every command run and its timestamp in an investigation log
- ✅ Verify backup integrity before restoring — backups may also be compromised
- ❌ Don't reboot a compromised system before capturing volatile memory
- ❌ Don't delete malware samples before hashing and preserving them
- ❌ Don't notify the attacker (change passwords, block IPs) before gathering sufficient evidence
- ❌ Don't work from memory — document every finding in a structured log

## Common Pitfalls

- **Problem:** Log timestamps are inconsistent across systems
  **Solution:** Convert all times to UTC during collection; use ntpdate to check clock skew

- **Problem:** Evidence files are overwritten during investigation
  **Solution:** Always write to a separate evidence volume; mount the original read-only

- **Problem:** No clear timeline can be reconstructed
  **Solution:** Supplement with network flow data (NetFlow/IPFIX) and cloud audit logs (CloudTrail, Azure Monitor)

## Limitations

- Dynamic analysis (executing captured malware) requires an isolated sandbox environment
- Memory forensics requires root/SYSTEM-level access to the affected host
- Cloud provider logs may have retention limits — check log age before starting

## Related Skills

- `@malware-analysis` — Analyze malware artifacts extracted during IR
- `@mitre-attck-mapper` — Map observed TTPs to ATT&CK technique IDs
- `@threat-modeling-expert` — Use IR findings to update threat models
- `@security-audit` — Post-incident security audit of affected systems
