---
name: incident-response
description: Professional skills and methodologies for security incident response
version: 1.0.0
---

# Security Incident Response

## Overview

Security incident response is a critical process for handling security incidents. This skill provides methods, tools, and best practices for security incident response.

## Response Process

### 1. Preparation Phase

**Preparation Tasks:**
- Establish the response team
- Develop the response plan
- Prepare tools and resources
- Establish communication channels

### 2. Identification Phase

**Identify Incidents:**
- Monitor alerts
- Anomaly detection
- Log analysis
- User reports

### 3. Containment Phase

**Containment Measures:**
- Isolate affected systems
- Disable accounts
- Block network connections
- Preserve evidence

### 4. Eradication Phase

**Eliminate Threats:**
- Remove malware
- Patch vulnerabilities
- Reset credentials
- Clean backdoors

### 5. Recovery Phase

**Restore Systems:**
- Restore from backups
- Verify system integrity
- Monitor systems
- Gradually restore services

### 6. Lessons Learned Phase

**Document Lessons:**
- Incident report
- Lessons learned
- Improvement actions
- Update procedures

## Tool Usage

### Log Analysis

**Using Splunk:**
```bash
# Search logs
index=security event_type="failed_login"

# Statistical analysis
index=security | stats count by src_ip

# Time series analysis
index=security | timechart count by event_type
```

**Using ELK:**
```bash
# Elasticsearch query
GET /logs/_search
{
  "query": {
    "match": {
      "event_type": "malware"
    }
  }
}
```

### Forensics Tools

**Using Volatility:**
```bash
# Analyze memory dump
volatility -f memory.dump imageinfo

# List processes
volatility -f memory.dump --profile=Win7SP1x64 pslist

# Extract process memory
volatility -f memory.dump --profile=Win7SP1x64 memdump -p 1234 -D output/
```

**Using Autopsy:**
```bash
# Launch Autopsy
# Create case
# Add evidence
# Analyze data
```

### Network Analysis

**Using Wireshark:**
```bash
# Capture traffic
wireshark -i eth0

# Analyze PCAP file
wireshark -r capture.pcap

# Filter traffic
# Display filter: ip.addr == 192.168.1.100
# Capture filter: host 192.168.1.100
```

**Using tcpdump:**
```bash
# Capture traffic
tcpdump -i eth0 -w capture.pcap

# Analyze traffic
tcpdump -r capture.pcap -A
```

## Incident Types

### Malware

**Response Steps:**
1. Isolate affected systems
2. Collect samples
3. Analyze malware
4. Eliminate threats
5. Patch vulnerabilities

**Tools:**
- VirusTotal
- Cuckoo Sandbox
- YARA rules

### Data Breach

**Response Steps:**
1. Confirm breach scope
2. Contain the breach
3. Assess impact
4. Notify stakeholders
5. Patch vulnerabilities

**Checklist Items:**
- Volume of leaked data
- Affected users
- Leak channels
- Data sensitivity

### Denial of Service

**Response Steps:**
1. Confirm attack type
2. Enable mitigation measures
3. Filter malicious traffic
4. Monitor system status
5. Restore normal services

**Mitigation Measures:**
- DDoS protection services
- Traffic scrubbing
- Rate limiting
- CDN protection

### Unauthorized Access

**Response Steps:**
1. Disable affected accounts
2. Reset credentials
3. Review access logs
4. Assess data access
5. Patch vulnerabilities

**Checklist Items:**
- Access time
- Accessed content
- Access source
- Data modifications

## Response Checklist

### Preparation Phase
- [ ] Establish response team
- [ ] Develop response plan
- [ ] Prepare tools
- [ ] Establish communication channels

### Identification Phase
- [ ] Confirm incident
- [ ] Collect information
- [ ] Assess impact
- [ ] Document timeline

### Containment Phase
- [ ] Isolate systems
- [ ] Disable accounts
- [ ] Block connections
- [ ] Preserve evidence

### Eradication Phase
- [ ] Remove threats
- [ ] Patch vulnerabilities
- [ ] Reset credentials
- [ ] Verify eradication

### Recovery Phase
- [ ] Restore systems
- [ ] Verify integrity
- [ ] Monitor systems
- [ ] Restore services

### Lessons Learned Phase
- [ ] Write report
- [ ] Document lessons learned
- [ ] Implement improvements
- [ ] Update procedures

## Best Practices

### 1. Preparation

- Establish response team
- Develop response plan
- Conduct regular drills
- Prepare tools

### 2. Response

- Respond quickly
- Process systematically
- Document all actions
- Protect evidence

### 3. Communication

- Internal communication
- External notifications
- Status updates
- Post-incident reports

### 4. Improvement

- Incident analysis
- Process improvement
- Tool updates
- Training enhancement

## Important Notes

- Respond quickly
- Protect evidence
- Document actions
- Comply with laws and regulations
