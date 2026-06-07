# IR Playbook: Insider Threat

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-007 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | High |
| MITRE ATT&CK | TA0009 Collection - T1213 Data from Information Repositories |

## 1. Incident Overview

Insider threats involve malicious or negligent actions by employees, contractors, or third parties with legitimate access. In banking environments insiders may abuse access to customer accounts, transaction systems, or confidential data for financial gain, espionage, or sabotage. Particularly dangerous due to legitimate access bypassing perimeter controls.

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| SIEM | Access outside business hours, bulk data queries, access to non-job-related systems |
| DLP | Sensitive data copied to USB, personal email, cloud storage |
| EDR | Unusual application usage, screen capture tools, data staging |
| HR system | Resignation notice, disciplinary action, performance issues |
| Access logs | Privilege escalation attempts, access to peer accounts |

## 3. Triage Checklist

- [ ] Identify subject employee - role, access level, tenure
- [ ] Determine trigger for investigation - alert, HR tip, anomaly
- [ ] Review access logs for past 30-90 days
- [ ] Check DLP alerts associated with user
- [ ] Identify data repositories accessed beyond job function
- [ ] Check for data staging (large archives, external transfers)
- [ ] Coordinate with HR and Legal before any action

## 4. Containment

### Immediate (0-1 hour)
- DO NOT alert the subject - covert investigation phase first
- Increase monitoring on subject account silently
- Preserve all logs associated with subject account
- Brief CISO, HR, and Legal - establish need-to-know

### Short-term (1-24 hours)
- Review all data accessed and transferred in investigation window
- Identify accomplices if data was shared externally
- Prepare evidence package for Legal
- Plan account suspension timing with HR (typically at termination)

## 5. Investigation

### Key Questions
1. What data was accessed or exfiltrated?
2. What is the motive - financial, espionage, grievance?
3. Are there external parties involved (organized crime, competitor)?
4. What is the timeline of suspicious activity?

### Evidence Collection
SIEM query - after hours access
index=auth user="<subject>" | where hour(_time) < 7 OR hour(_time) > 20
Bulk data access
index=db_logs user="<subject>" action=SELECT | stats count by table | sort -count
DLP events
index=dlp user="<subject>" | stats count by policy_triggered, destination
USB activity (Windows)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-DriverFrameworks-UserMode/Operational'; Id=2003}

### IOCs to Hunt
- External email addresses data was sent to
- Personal cloud storage domains (Dropbox, Google Drive, WeTransfer)
- USB device serial numbers
- Printing large volumes of sensitive documents
- VPN access from unusual locations

## 6. Eradication

- Revoke all access at point of termination or investigation conclusion
- Recover company assets (laptop, tokens, access cards)
- Change shared credentials subject had access to
- Review and revoke any API keys or service accounts owned by subject

## 7. Recovery

- Audit all actions taken by subject in past 90 days
- Notify affected customers if their data was accessed inappropriately
- Review access control model to enforce least privilege
- Implement user behavior analytics (UBA) if not present

## 8. Post-Incident

### Lessons Learned
- Were access controls aligned with job function (least privilege)?
- Did UBA/UEBA detect behavioral anomalies?
- Was offboarding process followed for recently departed employees?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Contain (TTC) | |
| Data accessed inappropriately | |
| Regulatory notification required | Yes / No |
| Legal action taken | Yes / No |
