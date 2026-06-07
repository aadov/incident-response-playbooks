# IR Playbook: DDoS Attack

## Metadata
| Field | Value |
|-------|-------|
| Playbook ID | IR-008 |
| Version | 1.0 |
| Created | 2026-06-07 |
| Author | Alexander Dovbnya |
| Severity | High |
| MITRE ATT&CK | TA0040 Impact - T1498 Network Denial of Service |

## 1. Incident Overview

DDoS attacks overwhelm infrastructure with traffic to deny service to legitimate users. Banks are frequent targets due to high visibility and financial impact of downtime. Attack types include volumetric (bandwidth exhaustion), protocol (SYN flood, ICMP flood), and application layer (HTTP flood targeting login, API endpoints). Regulatory SLA obligations make rapid response critical.

## 2. Detection Sources

| Source | Signal |
|--------|--------|
| Network monitoring | Bandwidth spike, PPS spike exceeding baseline |
| Firewall | SYN flood, connection table exhaustion |
| WAF | HTTP request rate spike, anomalous User-Agent distribution |
| ISP | Upstream traffic anomaly notification |
| Monitoring | Application response time spike, availability drop |

## 3. Triage Checklist

- [ ] Confirm service degradation is DDoS vs infrastructure failure
- [ ] Identify attack type - volumetric, protocol, or application layer
- [ ] Measure attack volume (Gbps/Mpps for volumetric, RPS for app layer)
- [ ] Identify attack source - single IP, botnet, amplification reflection
- [ ] Assess which services are affected - internet-facing, internal, or both
- [ ] Check if attack is cover for another attack (distraction DDoS)
- [ ] Contact ISP/upstream provider for traffic scrubbing

## 4. Containment

### Immediate (0-1 hour)
- Activate DDoS mitigation service (Cloudflare, Akamai, ISP scrubbing)
- Enable rate limiting on affected endpoints
- Block top attacking IPs/subnets/ASNs at upstream firewall
- Enable CAPTCHA or JS challenge on web application
- Notify NOC and management - activate incident bridge

### Short-term (1-24 hours)
- Coordinate with ISP for upstream null-routing if volumetric
- Implement geo-blocking if attack concentrated from specific regions
- Scale infrastructure if cloud-based (auto-scaling, CDN)
- Preserve attack traffic samples for analysis

## 5. Investigation

### Key Questions
1. Is this a distraction DDoS concealing another attack?
2. Who is the likely threat actor - hacktivist, criminal, competitor?
3. Was attack preceded by reconnaissance or threats?
4. Are there other incidents occurring simultaneously?

### Evidence Collection
Network traffic analysis
tcpdump -i eth0 -w /tmp/ddos_capture.pcap -c 100000
Top source IPs
netstat -ntu | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -nr | head -20
SYN flood detection
netstat -ntp | grep SYN_RECV | wc -l
Apache/Nginx - top requesting IPs
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -nr | head -20

### IOCs to Hunt
- Botnet C2 infrastructure in attack traffic
- Amplification reflectors (DNS, NTP, SSDP servers)
- Attack tool signatures in User-Agent
- Simultaneous login attempts during DDoS (distraction indicator)

## 6. Eradication

- Remove attack traffic via scrubbing center
- Implement permanent rate limiting rules post-attack
- Block identified botnet IPs via threat intelligence feed
- Harden amplification vectors (disable open DNS recursion, NTP monlist)

## 7. Recovery

- Confirm service restoration and normal response times
- Gradually re-enable blocked traffic after attack subsides
- Restore any failover configurations to primary
- Conduct post-attack infrastructure assessment

## 8. Post-Incident

### Lessons Learned
- Was DDoS mitigation service activated fast enough?
- Was attack a distraction for another incident?
- Are SLA obligations to customers met or breached?

### Metrics
| Metric | Value |
|--------|-------|
| Time to Detect (TTD) | |
| Time to Mitigate | |
| Peak attack volume | |
| Service downtime | |
| SLA breach | Yes / No |
| Customer impact | |
