# IR Playbook: Brute Force / Account Compromise

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-001 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | High |
| MITRE ATT&CK | TA0006 Credential Access - T1110 Brute Force |

## 1. Incident Overview

A brute force attack involves systematic attempts to guess credentials by trying large numbers of username/password combinations. In banking environments this poses direct risk to customer accounts, admin panels, and internal systems. Account compromise may lead to unauthorized transactions, data theft, or lateral movement.

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| SIEM | Multiple failed logins from single IP (threshold: 5+ in 60s) |
| Wazuh | Rule 100001 - T1110 brute force level 10 |
| Suricata | sid:1000007 - HTTP POST login threshold |
| AD/LDAP | Account lockout events (EventID 4740) |
| App logs | HTTP 401/403 spike on authentication endpoints |

## 3. Triage Checklist

- [ ] Confirm alert threshold exceeded (not scheduled job or scan)
- [ ] Identify source IP - internal or external
- [ ] Check if any attempts succeeded (EventID 4624 after 4625 sequence)
- [ ] Identify targeted accounts - privileged or regular users
- [ ] Check geo-location of source IP - anomalous country/ASN
- [ ] Verify if same IP targeting multiple accounts (credential stuffing)

## 4. Containment

### Immediate (0-1 hour)
- Block source IP at perimeter firewall / WAF
- Lock targeted accounts showing successful login after brute force
- Force password reset on compromised accounts
- Notify SOC lead if privileged account targeted

### Short-term (1-24 hours)
- Implement IP-based rate limiting on authentication endpoints
- Enable MFA on targeted accounts if not already active
- Review and tighten account lockout policy (recommend: 5 attempts / 15 min)
- Search for lateral movement from compromised account

## 5. Investigation

### Key Questions
1. Did any login succeed? What was done post-authentication?
2. Is this targeted (specific user) or spray attack (many users)?
3. Are there other IPs in the same subnet or ASN involved?
4. Is the source IP on any threat intelligence feeds?

### Evidence Collection
Failed login events (Windows)
EventID: 4625 - Failed logon
EventID: 4740 - Account locked out
EventID: 4624 - Successful logon (correlate after 4625)Linux auth.log
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -nrSuricata eve.json query
cat /var/log/suricata/eve.json | python3 -c "
import sys, json
for line in sys.stdin:
e = json.loads(line)
if e.get('event_type') == 'alert' and '1000007' in str(e.get('alert',{}).get('signature_id','')):
print(e['timestamp'], e['src_ip'], e['alert']['signature'])
"### IOCs to Hunt
- Source IP across all log sources
- User-Agent strings from brute force tool (Hydra, Medusa, Burp)
- POST requests to /login, /auth, /wp-login.php, /admin
- Successful logins from same IP after failures

## 6. Eradication

- Remove attacker persistence if account was compromised (review created accounts, SSH keys, scheduled tasks)
- Rotate credentials for all affected accounts
- Review and revoke active sessions for compromised accounts
- Update WAF rules to block identified User-Agent patterns

## 7. Recovery

- Restore locked accounts after password reset and MFA enrollment
- Verify normal authentication patterns resumed
- Monitor affected accounts for 72 hours post-incident
- Confirm no unauthorized changes made during compromise window

## 8. Post-Incident

### Lessons Learned
- Was detection timely? What was dwell time from first attempt to alert?
- Were account lockout policies sufficient?
- Did MFA prevent compromise on targeted accounts?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Contain (TTC) | |
| Accounts targeted | |
| Accounts compromised | |
| Source IPs | |
