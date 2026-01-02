# Sample Log Files

This directory contains sample auth.log files for testing and demonstrating the log analyser.

## Files

### auth.log

Contains a mix of normal activity and attack patterns designed to trigger various detections.

| Time Range | Pattern | Expected Detection |
|------------|---------|-------------------|
| 08:00-09:05 | Normal logins and sudo | None |
| 09:05 | Single failed + success (typo) | None (below threshold) |
| 10:00-10:00:38 | 20 failed logins from 198.51.100.50 | **Brute Force** (HIGH) |
| 11:30-11:30:12 | 6 failures then success from 203.0.113.100 | **Brute Force** + **Credential Compromise** (CRITICAL) |
| 12:00-12:00:30 | 7 invalid users from 198.51.100.200 | **Brute Force** (username enumeration) |
| 13:00 | Normal sudo usage | None |
| 13:30 | jsmith attempts sudo (not in sudoers) | **Failed Privilege Escalation** (HIGH) |
| 14:00 | Failed su attempt | **Failed Privilege Escalation** (MEDIUM) |
| 14:30-16:00 | Normal activity | None |

### auth_normal.log

Contains only normal authentication activity with no attack patterns. Running the analyser against this file should produce no alerts.

Includes:
- Regular SSH logins (password and publickey)
- Normal sudo commands by authorised users
- Single typo followed by successful login (below compromise threshold)

## IP Address Ranges

All sample data uses documentation IP ranges per RFC 5737:

| Range | Purpose in Samples |
|-------|-------------------|
| 192.0.2.0/24 (TEST-NET-1) | Legitimate internal users |
| 198.51.100.0/24 (TEST-NET-2) | Attack sources |
| 203.0.113.0/24 (TEST-NET-3) | Attack sources |

## Usernames

All usernames are fictitious:
- `admin` - System administrator
- `deploy` - Deployment automation
- `jsmith` - Regular user (attempts privilege escalation)
- `backup` - Backup service account
- `monitor` - Monitoring service account
- `root`, `test`, `guest`, etc. - Attack targets

## Running the Analyser

```bash
# Should produce alerts
python -m analyzer samples/auth.log

# Should produce no alerts
python -m analyzer samples/auth_normal.log

# Verbose output with evidence
python -m analyzer samples/auth.log -v

# Export to JSON
python -m analyzer samples/auth.log -o report.json
```
