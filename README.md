# Incident Response Playbooks

Security incident response playbooks for SOC analysts covering detection, containment, investigation, eradication, and recovery phases. Based on NIST SP 800-61 framework with MITRE ATT&CK mapping.

## Playbook Index

| ID | Incident Type | Severity | MITRE ATT&CK |
|----|---------------|----------|--------------|
| [IR-001](playbooks/IR-001-brute-force.md) | Brute Force / Account Compromise | High | T1110 |
| [IR-002](playbooks/IR-002-malware.md) | Malware Detection | Critical | T1059 |
| [IR-003](playbooks/IR-003-phishing.md) | Phishing | High | T1566 |
| [IR-004](playbooks/IR-004-web-attack.md) | Web Application Attack (SQLi/XSS) | High | T1190 |
| [IR-005](playbooks/IR-005-data-exfiltration.md) | Data Exfiltration | Critical | T1041 |
| [IR-006](playbooks/IR-006-ransomware.md) | Ransomware | Critical | T1486 |
| [IR-007](playbooks/IR-007-insider-threat.md) | Insider Threat | High | T1213 |
| [IR-008](playbooks/IR-008-ddos.md) | DDoS Attack | High | T1498 |
| [IR-009](playbooks/IR-009-privilege-escalation.md) | Unauthorized Access / Privilege Escalation | Critical | T1078 |

## Playbook Structure

Each playbook follows NIST SP 800-61 incident response lifecycle:

1. **Incident Overview** - description and business impact
2. **Detection Sources** - where and how to detect
3. **Triage Checklist** - immediate verification steps
4. **Containment** - immediate (0-1h) and short-term (1-24h) actions
5. **Investigation** - key questions, evidence collection, IOCs
6. **Eradication** - removing attacker presence
7. **Recovery** - restoring normal operations
8. **Post-Incident** - lessons learned and metrics

## Framework Alignment

- **NIST SP 800-61** - Computer Security Incident Handling Guide
- **MITRE ATT&CK** - Tactics and techniques mapping per playbook
- **PICERL** - Preparation, Identification, Containment, Eradication, Recovery, Lessons Learned

## Lab Integration

Playbooks reference detection tools deployed in this portfolio:

| Tool | Repository |
|------|-----------|
| Wazuh SIEM | [wazuh-lab](https://github.com/aadov/wazuh-lab) |
| Suricata IDS + Zeek NSM | [network-analysis-lab](https://github.com/aadov/network-analysis-lab) |
| Greenbone OpenVAS | [vuln-management-lab](https://github.com/aadov/vuln-management-lab) |

## Key Skills Demonstrated

- Incident response procedure development (NIST SP 800-61)
- MITRE ATT&CK framework mapping
- Detection engineering (SIEM, EDR, IDS correlation)
- Evidence collection and forensic preservation
- Regulatory awareness (GDPR, PCI DSS)
- Banking sector threat landscape (SWIFT, core banking, payment systems)
