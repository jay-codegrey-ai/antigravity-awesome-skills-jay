---
name: ctf-methodology
description: "Structured CTF competition workflow covering recon, web exploitation, binary pwn, crypto, forensics, and reverse engineering — for authorized sandboxes only."
category: security
risk: offensive
source: community
date_added: "2026-03-05"
---

# CTF Methodology

> ⚠️ **AUTHORIZED USE ONLY** — This skill contains offensive security techniques applicable only to authorized CTF competitions, intentionally vulnerable lab environments, and educational sandboxes. Never apply these techniques to systems you do not own or have explicit written permission to test.

## Overview

A structured approach to Capture The Flag (CTF) competitions that guides you through every challenge category — web exploitation, binary exploitation (pwn), cryptography, forensics, reverse engineering, and OSINT. It provides a systematic workflow from initial recon through flag extraction, with a tool reference table per category and collaboration tips for team events.

## When to Use This Skill

- Use when participating in a CTF competition (HackTheBox, TryHackMe, CTFtime events, DEFCON CTF, etc.)
- Use when working through intentionally vulnerable machines in authorized lab environments
- Use when practicing specific attack categories (web, pwn, crypto, forensics, RE) in sandboxes
- Use when you need a quick tool or technique reminder during a timed event

## How It Works

### Phase 1: Initial Recon & Triage

Assess what you're working with before diving into exploitation.

```bash
# Enumerate open ports and services
nmap -sC -sV -oN initial.nmap <target-ip>
nmap -p- --min-rate 5000 -oN allports.nmap <target-ip>

# If a web service is running
curl -I http://<target-ip>
whatweb http://<target-ip>
nikto -h http://<target-ip>
```

Triage steps:
1. Categorize the challenge (web / pwn / crypto / forensics / RE / misc)
2. Note the point value — higher points = harder challenge
3. Check how many solves — lots of solves = more approachable
4. Read ALL provided hints and description carefully

### Phase 2: Web Exploitation

```bash
# Directory/file enumeration
gobuster dir -u http://<target> -w /usr/share/wordlists/dirb/common.txt -x php,html,txt
feroxbuster -u http://<target> -w /usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-words.txt

# Parameter fuzzing
ffuf -w params.txt -u "http://<target>/page?FUZZ=test"
wfuzz -c -z file,/usr/share/seclists/Fuzzing/LFI/LFI-gracefulsecurity-linux.txt \
      --hc 404 "http://<target>/page?file=FUZZ"

# SQL injection quick check
sqlmap -u "http://<target>/page?id=1" --dbs --batch

# Cookie/JWT inspection
jwt_tool <token> -t
```

Common web CTF vulnerabilities to check:
- LFI/RFI (`?file=../../../../etc/passwd`)
- SSTI (`{{7*7}}`, `${7*7}`)
- SQLi (error-based, blind, UNION)
- SSRF (internal service access)
- Insecure deserialization
- IDOR (change numeric IDs)
- XXE in XML inputs

### Phase 3: Binary Exploitation (Pwn)

```bash
# Initial binary analysis
file challenge
checksec --file=challenge        # Security mitigations
strings challenge | grep -i flag
ltrace ./challenge               # Library call trace
strace ./challenge               # System call trace

# Disassembly
objdump -d challenge | less
ghidra                           # Full decompiler (GUI)

# Debugging with pwndbg
gdb -q challenge
(gdb) run
(gdb) disas main
(gdb) pattern create 200         # Cyclic pattern for offset finding
```

Buffer overflow skeleton:
```python
from pwn import *

elf = ELF('./challenge')
p = process('./challenge')  # or remote('host', port)

offset = 64   # Find with: cyclic_find(p32(0x61616164))
payload = b'A' * offset
payload += p64(elf.sym['win'])   # Redirect to win function

p.sendline(payload)
p.interactive()
```

### Phase 4: Cryptography

```bash
# Frequency analysis / classical ciphers
python3 -c "from pycipher import *; print(Caesar('ENCODED').decipher(13))"

# CyberChef — use Magic wand for auto-detect
# URL: https://gchq.github.io/CyberChef/

# RSA with small e (e=3) or small private key
python3 -c "
from Crypto.PublicKey import RSA
from sympy import *
# Factor n if small
n = <modulus>
p, q = factorint(n).keys()
"

# Hash cracking
hashcat -m 0 hash.txt /usr/share/wordlists/rockyou.txt  # MD5
hashcat -m 1800 hash.txt /usr/share/wordlists/rockyou.txt  # SHA-512
john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
```

### Phase 5: Forensics & Steganography

```bash
# File type identification
file suspicious.*
binwalk -e suspicious.png          # Extract embedded files
foremost -i suspicious.bin         # File carving

# Image steganography
steghide extract -sf image.jpg     # Try empty password first
stegsolve                          # LSB analysis (GUI)
zsteg image.png                    # PNG/BMP steganography

# Metadata
exiftool image.jpg
strings image.jpg | grep -i flag

# PCAP analysis
tcpdump -r capture.pcap -A | grep -i flag
tshark -r capture.pcap -Y "http" -T fields -e http.request.uri
wireshark capture.pcap             # GUI

# Memory forensics
vol.py -f memory.dmp imageinfo
vol.py -f memory.dmp --profile=<profile> pslist
vol.py -f memory.dmp --profile=<profile> filescan | grep -i flag
```

### Phase 6: Reverse Engineering

```bash
# Static analysis
strings challenge | grep -E 'CTF|flag|{.*}'
objdump -d -M intel challenge | less

# Ghidra workflow
# 1. Import binary → Auto-analyze
# 2. Search → Memory → for flag format (e.g., "CTF{")
# 3. Symbol Tree → Functions → look for main, check, validate

# Dynamic analysis
ltrace ./challenge <<< "test_input"
strace ./challenge

# Anti-debugging bypass (gdb)
(gdb) catch syscall ptrace
(gdb) commands 1
> set ($eax) = 0
> continue
> end
```

### Phase 7: Flag Formats & Extraction

Common flag format patterns to look for:
```
CTF{...}
FLAG{...}
picoCTF{...}
HTB{...}
THM{...}
```

```bash
# Search recursively for flags after extraction
grep -r 'CTF{' .
grep -r 'flag{' . -i
find . -name "*.txt" -exec cat {} \; | grep -i flag
```

## Tool Reference by Category

| Category | Core Tools |
|---|---|
| Web | gobuster, ffuf, sqlmap, burpsuite, wfuzz |
| Pwn | pwntools, pwndbg, ghidra, checksec, gdb |
| Crypto | CyberChef, hashcat, john, sage, pycryptodome |
| Forensics | binwalk, foremost, volatility, wireshark, exiftool |
| Steganography | steghide, stegsolve, zsteg, outguess |
| Reverse Engineering | ghidra, radare2, angr, gdb+pwndbg |
| OSINT | OSINT Framework, Maltego, theHarvester |

## Best Practices

- ✅ Read the full challenge description — the flag format and hints are often embedded there
- ✅ Check `strings` and `file` on every provided binary/image before deeper analysis
- ✅ Document your approach even if you fail — writeups help teammates and future you
- ✅ Use CyberChef's Magic wand for unknown encodings before manual analysis
- ✅ Save all partial progress and working payloads
- ❌ Don't brute-force before checking for obvious entry points
- ❌ Don't skip port scanning — services on unusual ports are common
- ❌ Don't work solo on team events — coordinate categories with teammates
- ❌ Don't submit partial flags — verify you have the full format before submitting

## Common Pitfalls

- **Problem:** Binary segfaults at exact offset but payload doesn't work
  **Solution:** Check `checksec` for ASLR/PIE — if enabled, you need a leak gadget first

- **Problem:** Web page returns 200 but no useful content
  **Solution:** Check for JavaScript source, HTML comments, robots.txt, and `.git` exposure

- **Problem:** Encrypted data with "AES" but no key found
  **Solution:** Check for hardcoded key material in binary strings, environment variables, or adjacent config files

- **Problem:** Steganography tool finds nothing
  **Solution:** Try multiple tools; try both steghide (with common passwords) and zsteg on the same image

## Limitations

- Techniques here apply only to sandbox/CTF environments — never production systems
- Binary exploitation payloads are architecture/OS-specific; verify before using
- Some crypto attacks (e.g., lattice-based) require specialized math libraries (SageMath)

## Related Skills

- `@ethical-hacking-methodology` — Full pentest lifecycle for authorized real-world targets
- `@linux-privilege-escalation` — Escalation techniques useful in CTF post-exploitation
- `@web-security-testing` — Deep web exploitation methodology
- `@malware-analysis` — Useful for RE-heavy CTF challenges
