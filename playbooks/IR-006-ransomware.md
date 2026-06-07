# IR Playbook: Ransomware

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-006 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | Critical |
| MITRE ATT&CK | TA0040 Impact - T1486 Data Encrypted for Impact |

## 1. Incident Overview

Ransomware encrypts files and demands payment for decryption. In banking environments ransomware can halt operations, encrypt customer data, and trigger regulatory incidents. Modern ransomware groups use double extortion: encrypt AND exfiltrate data threatening public release. Response speed is critical - every minute allows further encryption spread.

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| EDR | Mass file rename/modification, shadow copy deletion, encryption API calls |
| Wazuh | FIM alerts on mass file changes |
| SIEM | VSS deletion (vssadmin delete shadows), wbadmin commands |
| User report | Files renamed with unknown extension, ransom note found |
| Backup system | Backup job failures, backup files encrypted |

## 3. Triage Checklist

- [ ] Identify patient zero - first infected host
- [ ] Determine ransomware family if possible (check ransom note, extension, ID Ransomware)
- [ ] Assess spread - how many hosts affected
- [ ] Check if domain controller or backup systems affected
- [ ] Determine if data exfiltration preceded encryption (double extortion)
- [ ] Identify encryption start time
- [ ] Confirm backups are intact and not encrypted

## 4. Containment

### Immediate (0-1 hour)
- ISOLATE ALL AFFECTED HOSTS IMMEDIATELY - disconnect from network
- Do NOT shut down (preserve encryption keys potentially in memory)
- Disable affected AD accounts used for lateral movement
- Block C2 IPs/domains at firewall
- Take backup systems offline if not yet affected
- Activate Business Continuity Plan

### Short-term (1-24 hours)
- Segment network to prevent further spread
- Identify and close initial access vector (RDP, phishing, VPN)
- Engage incident response retainer if available
- Do NOT pay ransom without legal and management approval

## 5. Investigation

### Key Questions
1. What was the initial access vector?
2. How did ransomware spread - RDP, SMB, domain-wide GPO?
3. Was data exfiltrated before encryption?
4. Are backups intact and recoverable?

### Evidence Collection
Windows Event Log - ransomware indicators
EventID 4688 - Process creation (vssadmin, wbadmin, bcdedit)
EventID 7045 - New service installed
EventID 4624/4625 - Lateral movement via pass-the-hash
VSS deletion command
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} | Where-Object {$_.Message -like 'vssadmin'}
Encrypted file extension survey
Get-ChildItem -Path C:\ -Recurse | Group-Object Extension | Sort-Object Count -Descending | Select-Object -First 20
Memory dump for encryption key recovery (before shutdown)
Use winpmem or DumpIt

### IOCs to Hunt
- Ransomware binary hash
- C2 infrastructure
- Lateral movement accounts
- Scheduled tasks or services created
- Shadow copy deletion commands

## 6. Eradication

- Reimage all affected systems from clean media
- Reset ALL domain credentials (assume full credential compromise)
- Patch initial access vulnerability before reconnecting systems
- Rebuild domain controller from backup if affected

## 7. Recovery

- Restore from last known clean backup
- Verify backup integrity before restoration
- Prioritize recovery order: critical banking systems first
- Test restored systems in isolated environment before production
- Monitor restored systems intensively for re-infection

## 8. Post-Incident

### Lessons Learned
- Were backups isolated from production network (air-gapped)?
- Was EDR in prevention or detection-only mode?
- How long was dwell time before encryption began?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Contain (TTC) | |
| Hosts encrypted | |
| Recovery Time Objective met | Yes / No |
| Ransom paid | Yes / No |
| Regulatory notification required | Yes / No |
