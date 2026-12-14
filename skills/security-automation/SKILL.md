---
name: security-automation
description: Professional skills and methodologies for security automation
version: 1.0.0
---

# Security Automation

## Overview

Security automation is a critical means to enhance the efficiency of security operations. This skill set provides methodologies, tools, and best practices for security automation.

## Automation Scenarios

### 1. Vulnerability Scanning

**Automated Scanning:**
- Scheduled scanning
- CI/CD integration
- Result analysis
- Report generation

### 2. Security Testing

**Automated Testing:**
- Unit testing
- Integration testing
- Security testing
- Regression testing

### 3. Incident Response

**Automated Response:**
- Event detection
- Automatic containment
- Alert notification
- Evidence collection

### 4. Compliance Checks

**Automated Compliance:**
- Configuration checks
- Policy validation
- Report generation
- Remediation recommendations

## Tools and Frameworks

### Vulnerability Scanning Automation

**Using Nessus API:**
```python
import requests

# Create scan
def create_scan(target, scan_name):
    url = "https://nessus:8834/scans"
    headers = {"X-ApiKeys": "access_key:secret_key"}
    data = {
        "uuid": "template-uuid",
        "settings": {
            "name": scan_name,
            "text_targets": target
        }
    }
    response = requests.post(url, json=data, headers=headers)
    return response.json()

# Launch scan
def launch_scan(scan_id):
    url = f"https://nessus:8834/scans/{scan_id}/launch"
    headers = {"X-ApiKeys": "access_key:secret_key"}
    response = requests.post(url, headers=headers)
    return response.json()
```

**Using OpenVAS API:**
```python
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp

# Connect to OpenVAS
connection = UnixSocketConnection()
gmp = Gmp(connection)
gmp.authenticate('username', 'password')

# Create scan task
target = gmp.create_target(name='target', hosts=['192.168.1.0/24'])
config = gmp.get_configs()[0]
scanner = gmp.get_scanners()[0]

task = gmp.create_task(
    name='scan_task',
    config_id=config['id'],
    target_id=target['id'],
    scanner_id=scanner['id']
)

# Launch scan
gmp.start_task(task['id'])
```

### CI/CD Integration

**Jenkins Pipeline:**
```groovy
pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                sh 'npm audit'
                sh 'snyk test'
                sh 'sonar-scanner'
            }
        }
        stage('Vulnerability Scan') {
            steps {
                sh 'nmap --script vuln target'
            }
        }
    }
    post {
        always {
            publishHTML([
                reportDir: 'reports',
                reportFiles: 'report.html',
                reportName: 'Security Report'
            ])
        }
    }
}
```

**GitHub Actions:**
```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Run Snyk
        uses: snyk/actions/node@master
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
      - name: Run SonarQube
        uses: sonarsource/sonarqube-scan-action@master
        env:
          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
```

### Security Testing Automation

**Using OWASP ZAP:**
```python
from zapv2 import ZAPv2

# Start ZAP
zap = ZAPv2(proxies={'http': 'http://127.0.0.1:8080'})

# Start scan
zap.urlopen('http://target.com')
zap.spider.scan('http://target.com')
while int(zap.spider.status()) < 100:
    time.sleep(1)

# Active scan
zap.ascan.scan('http://target.com')
while int(zap.ascan.status()) < 100:
    time.sleep(1)

# Get results
alerts = zap.core.alerts()
```

**Using Burp Suite:**
```python
from burp import IBurpExtender, IScannerCheck

class BurpExtender(IBurpExtender, IScannerCheck):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Security Automation")
        callbacks.registerScannerCheck(self)
    
    def doPassiveScan(self, baseRequestResponse):
        # Passive scan logic
        return None
    
    def doActiveScan(self, baseRequestResponse, insertionPoint):
        # Active scan logic
        return None
```

### Incident Response Automation

**Using Splunk:**
```python
import splunklib.client as client

# Connect to Splunk
service = client.connect(
    host='splunk.example.com',
    port=8089,
    username='admin',
    password='password'
)

# Search for security events
search_query = 'index=security event_type="malware"'
kwargs = {"earliest_time": "-1h", "latest_time": "now"}
search = service.jobs.create(search_query, **kwargs)

# Process results
for result in search:
    if result['severity'] == 'high':
        # Automated response
        send_alert(result)
        isolate_system(result['host'])
```

**Using ELK Stack:**
```python
from elasticsearch import Elasticsearch

# Connect to Elasticsearch
es = Elasticsearch(['localhost:9200'])

# Search for security events
query = {
    "query": {
        "match": {
            "event_type": "intrusion"
        }
    }
}

results = es.search(index="security", body=query)

# Automated response
for hit in results['hits']['hits']:
    if hit['_source']['severity'] == 'critical':
        # Automatic containment
        block_ip(hit['_source']['src_ip'])
        send_alert(hit['_source'])
```

## Automation Scripts

### Vulnerability Scanning Script

```python
#!/usr/bin/env python3
import subprocess
import json
import smtplib
from email.mime.text import MIMEText

def run_nmap_scan(target):
    """Run Nmap scan"""
    result = subprocess.run(
        ['nmap', '--script', 'vuln', '-oJ', '-', target],
        capture_output=True,
        text=True
    )
    return json.loads(result.stdout)

def analyze_results(results):
    """Analyze scan results"""
    vulnerabilities = []
    for host in results.get('hosts', []):
        for port in host.get('ports', []):
            for script in port.get('scripts', []):
                if script.get('id') == 'vuln':
                    vulnerabilities.append({
                        'host': host['address'],
                        'port': port['portid'],
                        'vuln': script.get('output', '')
                    })
    return vulnerabilities

def send_report(vulnerabilities):
    """Send report"""
    if vulnerabilities:
        msg = MIMEText(f"Found {len(vulnerabilities)} vulnerabilities")
        msg['Subject'] = 'Vulnerability Scan Report'
        msg['From'] = 'security@example.com'
        msg['To'] = 'admin@example.com'
        
        with smtplib.SMTP('smtp.example.com') as server:
            server.send_message(msg)

def main():
    target = input("Enter target IP: ")
    results = run_nmap_scan(target)
    vulnerabilities = analyze_results(results)
    send_report(vulnerabilities)
    print(json.dumps(vulnerabilities, indent=2))

if __name__ == '__main__':
    main()
```

### Security Testing Script

```python
#!/usr/bin/env python3
import requests
from urllib.parse import urlparse

def check_ssl_certificate(url):
    """Check SSL certificate"""
    try:
        response = requests.get(url, verify=False)
        cert = response.headers.get('SSL-Server-Certificate')
        if not cert:
            return {'url': url, 'issue': 'No SSL certificate'}
        return {'url': url, 'status': 'OK'}
    except Exception as e:
        return {'url': url, 'issue': str(e)}

def check_headers(url):
    """Check security headers"""
    try:
        response = requests.get(url)
        headers = {
            'X-Frame-Options': response.headers.get('X-Frame-Options'),
            'X-Content-Type-Options': response.headers.get('X-Content-Type-Options'),
            'Strict-Transport-Security': response.headers.get('Strict-Transport-Security')
        }
        
        issues = []
        if not headers['X-Frame-Options']:
            issues.append('Missing X-Frame-Options header')
        if not headers['X-Content-Type-Options']:
            issues.append('Missing X-Content-Type-Options header')
        if not headers['Strict-Transport-Security']:
            issues.append('Missing Strict-Transport-Security header')
        
        return {'url': url, 'headers': headers, 'issues': issues}
    except Exception as e:
        return {'url': url, 'issue': str(e)}

def main():
    urls = [
        'https://example.com',
        'https://secure.example.com'
    ]
    
    results = []
    for url in urls:
        ssl_result = check_ssl_certificate(url)
        headers_result = check_headers(url)
        
        result = {
            'url': url,
            'ssl': ssl_result,
            'headers': headers_result
        }
        results.append(result)
    
    print(json.dumps(results, indent=2))

if __name__ == '__main__':
    main()
```

### Incident Response Script

```python
#!/usr/bin/env python3
import socket
import subprocess
import json

def detect_intrusion():
    """Detect potential intrusions"""
    # Check for suspicious processes
    result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
    suspicious_processes = []
    
    for line in result.stdout.split('\n'):
        if any(keyword in line for keyword in ['nc', 'netcat', 'reverse-shell']):
            suspicious_processes.append(line.strip())
    
    return suspicious_processes

def isolate_system(ip):
    """Isolate compromised system"""
    try:
        # Block network access
        subprocess.run(['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'])
        subprocess.run(['iptables', '-A', 'OUTPUT', '-d', ip, '-j', 'DROP'])
        return True
    except Exception as e:
        return False

def collect_evidence(ip):
    """Collect evidence from compromised system"""
    evidence = {
        'ip': ip,
        'processes': [],
        'network_connections': []
    }
    
    try:
        # Collect process list
        result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
        evidence['processes'] = result.stdout.split('\n')
        
        # Collect network connections
        result = subprocess.run(['netstat', '-an'], capture_output=True, text=True)
        evidence['network_connections'] = result.stdout.split('\n')
        
        return evidence
    except Exception as e:
        return {'error': str(e)}

def send_alert(evidence):
    """Send alert"""
    msg = json.dumps(evidence)
    # Send to SIEM or security team
    print(f"Alert: {msg}")

def main():
    # Detect intrusions
    suspicious_processes = detect_intrusion()
    
    if suspicious_processes:
        for process in suspicious_processes:
            ip = socket.gethostbyname(socket.gethostname())
            evidence = collect_evidence(ip)
            send_alert(evidence)
            
            # Isolate system
            isolate_system(ip)

if __name__ == '__main__':
    main()
```

## Best Practices

### 1. Automation Strategy

- Identify automatable scenarios
- Develop automation plans
- Implement gradually
- Continuously improve

### 2. Tool Selection

- Evaluate tool capabilities
- Consider integration options
- Assess cost implications
- Test and validate

### 3. Process Design

- Define clear steps
- Set trigger conditions
- Implement error handling
- Log operations

### 4. Monitoring and Maintenance

- Monitor automation tasks
- Regularly review results
- Update rules and scripts
- Optimize performance

## Important Considerations

- Ensure automation accuracy
- Set appropriate permissions
- Protect automation credentials
- Regularly review automation rules
