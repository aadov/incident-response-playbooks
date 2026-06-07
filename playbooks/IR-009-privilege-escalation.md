# IR Playbook: Unauthorized Access / Privilege Escalation

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-009 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | Critical |
| MITRE ATT&CK | TA0004 Privilege Escalation - T1078 Valid Accounts |

## 1. Incident Overview

Privilege escalation involves gaining higher access rights than authorized. In banking environments this may involve escalating from standard user to domain admin, accessing privileged banking systems (SWIFT, core banking, payment processing), or lateral movement using stolen credentials. Represents active attacker presence and requires immediate response.

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| SIEM | Privileged group membership changes, admin account created |
| Wazuh | Sudo usage anomalies, SUID binary execution |
| AD logs | EventID 4728 - member added to security-enabled global group |
| EDR | Token manipulation, process running with elevated privileges |
| PAM system | Privileged session anomaly, out-of-hours admin access |

## 3. Triage Checklist

- [ ] Identify account used for escalation - legitimate or compromised
- [ ] Determine escalation method - exploit, misconfiguration, stolen creds
- [ ] Identify what privileged access was gained
- [ ] Determine what actions were performed with elevated privileges
- [ ] Check for persistence mechanisms installed with elevated access
- [ ] Assess if domain admin or critical system access was achieved
- [ ] Review all systems accessed after escalation

## 4. Containment

### Immediate (0-1 hour)
- Disable compromised privileged account immediately
- Revoke elevated privileges granted during incident
- Force re-authentication on all active privileged sessions
- Block attacker IP at firewall if external origin confirmed
- If domain admin compromised: prepare for full credential reset

### Short-term (1-24 hours)
- Hunt for persistence (new accounts, scheduled tasks, services, registry keys)
- Review all actions performed under elevated privileges
- Rotate krbtgt password twice if Kerberos golden ticket suspected
- Review all privileged account usage for past 30 days

## 5. Investigation

### Key Questions
1. How was escalation achieved - exploit, misconfiguration, or credential theft?
2. What actions were taken with elevated privileges?
3. Was persistence established?
4. Is this part of a larger attack chain (initial access -> escalation -> exfil)?

### Evidence Collection
Windows - privileged group changes
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4728,4732,4756} | Select-Object TimeCreated, Message
New local admin accounts
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} | Select-Object TimeCreated, Message
Scheduled tasks created
Get-ScheduledTask | Where-Object {$_.Date -gt (Get-Date).AddDays(-1)}
Linux - sudo usage
grep sudo /var/log/auth.log | grep -v "session opened for user root by root"
SUID binaries (Linux privilege escalation)
find / -perm -4000 -type f 2>/dev/null

### IOCs to Hunt
- New privileged accounts created
- Unusual scheduled tasks or services
- LSASS dump attempts (credential harvesting)
- Pass-the-hash / pass-the-ticket indicators
- Abnormal Kerberos ticket requests (golden/silver ticket)

## 6. Eradication

- Remove all persistence mechanisms discovered
- Disable or delete unauthorized privileged accounts
- Patch vulnerability used for escalation
- Reset passwords for all accounts accessed during incident
- If AD compromise: full forest recovery assessment

## 7. Recovery

- Restore least-privilege access model
- Re-enable legitimate privileged accounts after credential rotation
- Implement privileged access workstations (PAW) if not present
- Enforce just-in-time (JIT) access for admin privileges

## 8. Post-Incident

### Lessons Learned
- Were privileged accounts protected by MFA and PAM?
- Was least-privilege model enforced?
- How quickly was escalation detected after it occurred?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Contain (TTC) | |
| Systems accessed with elevated privileges | |
| Persistence mechanisms found | |
| Full credential reset required | Yes / No |
