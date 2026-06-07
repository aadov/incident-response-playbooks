# IR Playbook: Phishing

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-003 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | High |
| MITRE ATT&CK | TA0001 Initial Access - T1566 Phishing |

## 1. Incident Overview

Phishing involves deceptive emails or messages designed to steal credentials, deliver malware, or manipulate users into performing actions. In banking environments phishing targets employees (spear phishing for internal access) and customers (brand impersonation for account theft). A single successful phish can lead to full network compromise.

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| Email gateway | Suspicious sender domain, spoofed headers, malicious attachments |
| SIEM | User reported phishing, credential submission to external site |
| Proxy/DNS | Access to newly registered domains, typosquatting |
| EDR | Macro execution, Office spawning cmd/powershell |
| User report | Employee forwarded suspicious email to SOC |

## 3. Triage Checklist

- [ ] Obtain original email with full headers
- [ ] Identify sender domain - spoofed, lookalike, or legitimate compromised
- [ ] Check if email contains link, attachment, or both
- [ ] Analyze link - phishing page, malware download, or credential harvester
- [ ] Determine how many users received the email
- [ ] Check if any user clicked the link or opened the attachment
- [ ] Check if any credentials were submitted

## 4. Containment

### Immediate (0-1 hour)
- Pull email from all mailboxes (email gateway purge)
- Block sender domain and IP at email gateway
- Block phishing URL at proxy/DNS/firewall
- Lock accounts of users who submitted credentials
- Isolate endpoints where attachment was opened

### Short-term (1-24 hours)
- Force password reset for affected users
- Enroll affected users in MFA if not active
- Search for similar emails in 30-day window (same campaign)
- Submit phishing URL/attachment to threat intelligence platforms

## 5. Investigation

### Key Questions
1. Was this targeted (spear phishing specific employees) or bulk?
2. Did any user submit credentials or execute attachment?
3. Is the phishing kit impersonating our organization externally (customer phishing)?
4. Are there indicators of a larger campaign (same infrastructure)?

### Evidence Collection
Email header analysis
Received: headers - trace actual sending path
X-Originating-IP - actual sender IP
DKIM/SPF/DMARC results
URL analysis
whois <phishing-domain>
dig <phishing-domain>
curl -I <phishing-url>  # check redirects
Attachment analysis
sha256sum <attachment>
Submit to: https://www.virustotal.com
Sandbox: https://app.any.run

### IOCs to Hunt
- Sender email address and domain
- Phishing URL and IP
- Attachment hash
- Subject line variations
- Links to infrastructure (same IP hosting multiple phishing domains)

## 6. Eradication

- Confirm all copies of phishing email removed from all mailboxes
- Takedown phishing domain if impersonating organization (contact registrar/hosting)
- Update email gateway rules to block campaign patterns
- Rotate credentials for all users who clicked or submitted data

## 7. Recovery

- Restore affected accounts after credential rotation and MFA enrollment
- Verify no persistence installed on endpoints where attachment was opened
- Notify affected customers if customer-facing phishing campaign detected
- Issue internal awareness notification to all staff

## 8. Post-Incident

### Lessons Learned
- Did email gateway catch the phishing email?
- How quickly did users report vs click?
- Was DMARC enforcement in place on our domain?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Contain (TTC) | |
| Users who received email | |
| Users who clicked | |
| Credentials compromised | |
