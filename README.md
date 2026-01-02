# Log Analyser

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A Python log analyser that detects suspicious authentication patterns in Linux auth.log files. Built to demonstrate detection engineering fundamentals using only Python's standard library (plus `rich` for pretty output).

## Quick Start

```bash
pip install -r requirements.txt
python -m analyzer samples/auth.log
```

## Detection Rules

| Rule | Severity | Trigger Condition | MITRE ATT&CK |
|------|----------|-------------------|--------------|
| **Brute Force Attack** | HIGH | 5+ failed logins from same IP within 10 minutes | [T1110](https://attack.mitre.org/techniques/T1110/) |
| **Credential Compromise** | CRITICAL | Successful login after 3+ prior failures | [T1110](https://attack.mitre.org/techniques/T1110/) |
| **User Enumeration** | MEDIUM | 3+ unique usernames attempted from same IP | [T1087](https://attack.mitre.org/techniques/T1087/) |
| **Failed Sudo** | HIGH | User not authorised for sudo ("NOT in sudoers") | [T1548](https://attack.mitre.org/techniques/T1548/) |
| **Failed Su** | MEDIUM | Failed su authentication attempt | [T1548](https://attack.mitre.org/techniques/T1548/) |

## Example Output

```
Log Analyser
Analysing: samples/auth.log

Found 7 security alert(s):

╭─  CRITICAL  ─────────────────────────────────────────────────────────────────╮
│ Credential Compromise                                                        │
│                                                                              │
│ Successful login for user 'root' from 203.0.113.100 after 6 failed attempts. │
│ This pattern strongly suggests credential compromise - the attacker has      │
│ likely guessed or obtained valid credentials. Immediate investigation and    │
│ password reset recommended.                                                  │
│                                                                              │
│ Time: 2026-01-15 11:30:12                                                    │
│ Source IP: 203.0.113.100                                                     │
│ Username: root                                                               │
│ MITRE ATT&CK: T1110                                                          │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─  HIGH  ─────────────────────────────────────────────────────────────────────╮
│ Brute Force Attack                                                           │
│                                                                              │
│ Detected 5 failed login attempts from 198.51.100.50 within 10 minutes. This  │
│ pattern is consistent with an automated password guessing attack.            │
│                                                                              │
│ Time: 2026-01-15 10:00:08                                                    │
│ Source IP: 198.51.100.50                                                     │
│ Username: admin                                                              │
│ MITRE ATT&CK: T1110                                                          │
╰──────────────────────────────────────────────────────────────────────────────╯

    Analysis Summary
┌──────────────────┬────┐
│ Events processed │ 46 │
│ Total alerts     │  7 │
│   CRITICAL       │  1 │
│   HIGH           │  4 │
│   MEDIUM         │  2 │
└──────────────────┴────┘
```

## Usage

```bash
python -m analyzer [OPTIONS] LOGFILE

Options:
  --failed-threshold INT  Failed attempts before brute force alert (default: 5)
  --time-window INT       Time window in minutes for clustering (default: 10)
  -o, --output PATH       Output file for JSON report
  -v, --verbose           Show detailed output including evidence
  -h, --help              Show this message and exit
```

### Examples

```bash
# Analyse with default settings
python -m analyzer /var/log/auth.log

# More sensitive detection (3 failures triggers alert)
python -m analyzer auth.log --failed-threshold 3 --time-window 5

# Export to JSON for SIEM integration
python -m analyzer auth.log --output report.json

# Verbose output with evidence lines
python -m analyzer auth.log -v
```

## Detection Logic

### Brute Force Attack

**What it detects:** Multiple failed login attempts from the same source IP within a time window.

**Why it matters:** Automated password guessing attacks typically generate many failures in rapid succession. While a single failed login is normal (typos happen), 5+ failures from the same IP in 10 minutes suggests automated attack tooling.

**Threshold rationale:**
- **5 failures** — Low enough to catch moderate attacks, high enough to filter out users having a bad day
- **10-minute window** — Captures both fast automated attacks and slower, careful attempts

### Credential Compromise

**What it detects:** A successful login that follows multiple failed attempts from the same IP/username combination.

**Why it matters:** This is the most critical detection. A successful login after several failures strongly suggests the attacker has guessed or obtained valid credentials. Unlike pure brute force (which often fails entirely), this pattern indicates the attacker is now inside your systems.

**Threshold rationale:**
- **3 prior failures** — Rules out simple typos (1-2 attempts) while catching actual credential guessing

### User Enumeration

**What it detects:** A single source IP attempting to authenticate as multiple different usernames.

**Why it matters:** Before attacking, adversaries often probe systems to discover which accounts exist. A legitimate user rarely logs in as 3+ different accounts from the same IP.

**Threshold rationale:**
- **3 unique usernames** — Balances catching enumeration vs. shared workstations with 1-2 users

### Privilege Escalation (sudo/su)

**What it detects:** Failed attempts to use sudo or su for privilege escalation.

**Why it matters:** "NOT in sudoers" events indicate someone attempting to gain root access without authorisation. This could be a compromised low-privilege account trying to escalate, or an insider threat.

**Why successful sudo is ignored:** Legitimate administrators use sudo constantly. Alerting on every successful sudo would create massive alert fatigue and obscure real threats.

## Tuning & False Positives

### Adjusting Sensitivity

| Situation | Adjustment |
|-----------|------------|
| Too many alerts from legitimate users | Increase `--failed-threshold` to 8-10 |
| Missing slow attacks | Increase `--time-window` to 30-60 minutes |
| High-security environment | Decrease `--failed-threshold` to 3 |

### Common False Positive Sources

1. **Automated scripts with old credentials** — Service accounts may retry failed connections
2. **Users with multiple accounts** — May trigger enumeration detection
3. **VPN/NAT IP addresses** — Multiple users behind same IP appear as single attacker
4. **Password rotation** — Users may fail several times with old password

### Recommended Approach

Start with defaults, review alerts for a few days, then tune:

```bash
# Initial analysis
python -m analyzer auth.log --output baseline.json

# After review, if too many false positives:
python -m analyzer auth.log --failed-threshold 8 --time-window 15
```

## Why Build This When Splunk Exists?

**For learning:** Enterprise SIEMs abstract away the detection logic. Building detectors from scratch teaches you exactly what patterns indicate an attack and why thresholds are set where they are. When you later configure Splunk correlation rules, you'll understand the trade-offs.

**For interviews:** This project demonstrates:
- Understanding of authentication attack patterns (brute force, credential stuffing, privilege escalation)
- Ability to translate security concepts into working code
- Familiarity with MITRE ATT&CK framework
- Practical skills with log parsing, regex, and stateful event correlation

**For small environments:** Not every organisation needs a full SIEM. A lightweight Python script that runs from cron can provide 80% of the value for auth log monitoring at 0% of the cost.

**For incident response:** When investigating a suspected breach, you may not have immediate SIEM access. A portable script that runs directly on the compromised host provides rapid triage capability.

## Limitations

**Single-file analysis only** — This tool analyses one log file at a time. It doesn't correlate across multiple hosts or persist state between runs.

**No real-time monitoring** — Designed for batch analysis of existing logs, not continuous monitoring. For real-time detection, consider fail2ban or a proper SIEM.

**Timestamp limitations** — auth.log doesn't include the year. The tool assumes current year, which may cause issues when analysing logs spanning a year boundary.

**No geolocation or reputation** — The tool doesn't know if an IP is from a known-bad ASN or unusual geography. It only detects behavioural patterns.

**Limited log format support** — Currently only parses Debian/Ubuntu auth.log format. Other distributions may use different formats.

## Sample Data

The `samples/` directory contains test log files:

| File | Description |
|------|-------------|
| `auth.log` | Contains various attack patterns for testing |
| `auth_normal.log` | Clean log with no attacks (should produce zero alerts) |

See `samples/README.md` for detailed documentation of what patterns are in each file.

All sample data uses RFC 5737 documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) and fictitious usernames.

## Project Structure

```
log-analyzer/
├── analyzer/
│   ├── __main__.py      # Entry point
│   ├── cli.py           # Argument parsing
│   ├── models.py        # Event, Alert dataclasses
│   ├── output.py        # Formatting, JSON export
│   ├── parsers/
│   │   └── auth_log.py  # auth.log parser
│   └── detectors/
│       ├── brute_force.py
│       ├── compromise.py
│       ├── enumeration.py
│       └── privilege.py
├── samples/             # Test log files
└── tests/               # Unit tests
```

## Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

## Requirements

- Python 3.8+
- rich (for terminal output)

## Licence

MIT
