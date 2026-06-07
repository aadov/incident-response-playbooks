# IR Playbook: Data Exfiltration

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-005 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | Critical |
| MITRE ATT&CK | TA0010 Exfiltration - T1041 Exfiltration Over C2 Channel |

## 1. Incident Overview

Data exfiltration is unauthorized transfer of sensitive data outside the organization. In banking environments this includes customer PII, account credentials, transaction data, and internal financial information. May occur via network transfer, cloud storage, email, USB, or covert channels. Regulatory implications are severe (GDPR, PCI DSS, NBK requirements).

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| DLP | Large file transfers, sensitive data patterns in outbound traffic |
| Firewall | Unusual outbound volume, connections to unknown external IPs |
| Zeek | conn.log - large bytes_out, unusual destination ports |
| SIEM | After-hours data access, bulk database queries |
| EDR | Archive creation (zip/rar), cloud sync tools, USB activity |

## 3. Triage Checklist

- [ ] Identify source host and user account
- [ ] Determine destination - external IP, cloud service, email
- [ ] Estimate volume of data transferred
- [ ] Classify data type - PII, financial, credentials, IP
- [ ] Determine timeframe - when did exfiltration begin
- [ ] Check if exfiltration is ongoing or completed
- [ ] Identify method - HTTP/S, FTP, DNS tunneling, email, USB

## 4. Containment

### Immediate (0-1 hour)
- Block destination IP/domain at firewall
- Isolate source host if exfiltration ongoing
- Suspend user account if insider threat suspected
- Preserve all network logs before rotation
- Notify CISO and Legal immediately

### Short-term (1-24 hours)
- Block cloud storage services if used as exfil channel (Dropbox, Google Drive, etc.)
- Review all outbound traffic from source host for past 30 days
- Identify all data repositories accessed by compromised account
- Engage Legal for regulatory notification timeline assessment

## 5. Investigation

### Key Questions
1. What specific data was exfiltrated?
2. How long has exfiltration been occurring?
3. Is this insider threat or external attacker using compromised account?
4. Has data appeared on dark web or been shared externally?

### Evidence Collection
Zeek conn.log - large outbound transfers
cat /usr/local/zeek/logs/current/conn.log | awk '$9 > 1000000 {print $1, $3, $5, $9}' | sort -k4 -nr | head -20
Firewall outbound by volume
Query SIEM for bytes_out > 100MB per session
Windows - recent large file access
Get-ChildItem -Path C:\ -Recurse -File | Where-Object {$_.LastAccessTime -gt (Get-Date).AddDays(-1)} | Sort-Object Length -Descending | Select-Object -First 20
Email exfiltration check
Review sent items for large attachments or forwarding rules to external addresses

### IOCs to Hunt
- Destination IPs and domains
- Exfiltration tool artifacts (7zip, WinRAR, rclone, megasync)
- Staging directories (temp folders with compressed archives)
- DNS tunneling indicators (high query volume, long subdomains)
- After-hours authentication events

## 6. Eradication

- Revoke all access for compromised account
- Remove exfiltration tools or malware from host
- Audit and remove unauthorized cloud sync applications
- Review and tighten DLP policies based on exfil method used

## 7. Recovery

- Restore host from clean backup if malware was present
- Re-provision user account with least-privilege after investigation
- Implement additional monitoring on previously targeted data repositories
- Review data classification and access controls

## 8. Post-Incident

### Lessons Learned
- Were DLP controls sufficient to detect/prevent exfiltration?
- Was data encrypted at rest - does exfiltration still expose plaintext data?
- What regulatory notifications are required and within what timeframe?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Contain (TTC) | |
| Data volume exfiltrated | |
| Records affected | |
| Regulatory notification required | Yes / No |
| Notification deadline | |
