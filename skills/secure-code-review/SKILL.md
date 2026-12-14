---
name: secure-code-review
description: Professional skills and methodologies for security code review
version: 1.0.0
---

# Security Code Review

## Overview

Security code review is a critical method for identifying vulnerabilities in code. This skill provides methods, tools, and best practices for security code review.

## Scope of Review

### 1. Input Validation

**Check Items:**
- User input validation
- Parameter validation
- Data filtering
- Boundary checks

### 2. Output Encoding

**Check Items:**
- XSS protection
- Output encoding
- Content Security Policy (CSP)
- Response header configuration

### 3. Authentication and Authorization

**Check Items:**
- Authentication mechanisms
- Session management
- Access control
- Password handling

### 4. Encryption and Keys

**Check Items:**
- Data encryption
- Key management
- Hashing algorithms
- Random number generation

## Review Methods

### 1. Static Analysis

**Use SAST Tools:**
```bash
# SonarQube
sonar-scanner

# Checkmarx
# Use Web Interface

# Fortify
sourceanalyzer -b project build.sh
sourceanalyzer -b project -scan

# Semgrep
semgrep --config=auto .
```

### 2. Manual Review

**Review Checklist:**
- [ ] Input validation
- [ ] Output encoding
- [ ] SQL Injection
- [ ] XSS vulnerabilities
- [ ] Authentication and authorization
- [ ] Encryption usage
- [ ] Error handling
- [ ] Logging

### 3. Code Pattern Recognition

**Dangerous Functions:**
```python
# Python Dangerous Functions
eval()
exec()
pickle.loads()
os.system()
subprocess.call()
```

```java
// Java Dangerous Functions
Runtime.exec()
ProcessBuilder()
Class.forName()
```

```php
// PHP Dangerous Functions
eval()
exec()
system()
passthru()
```

## Common Vulnerability Patterns

### SQL Injection

**Vulnerable Code:**
```java
String query = "SELECT * FROM users WHERE id = " + userId;
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(query);
```

**Secure Code:**
```java
String query = "SELECT * FROM users WHERE id = ?";
PreparedStatement stmt = connection.prepareStatement(query);
stmt.setInt(1, userId);
ResultSet rs = stmt.executeQuery();
```

### XSS Vulnerabilities

**Vulnerable Code:**
```javascript
document.innerHTML = userInput;
element.innerHTML = "<div>" + userInput + "</div>";
```

**Secure Code:**
```javascript
element.textContent = userInput;
element.setAttribute("data-value", userInput);
// Or use an encoding library
element.innerHTML = escapeHtml(userInput);
```

### Command Injection

**Vulnerable Code:**
```python
import os
os.system("ping " + user_input)
```

**Secure Code:**
```python
import subprocess
subprocess.run(["ping", "-c", "1", validated_input])
```

### Path Traversal

**Vulnerable Code:**
```java
String filePath = "/uploads/" + fileName;
File file = new File(filePath);
```

**Secure Code:**
```java
String basePath = "/uploads/";
String fileName = Paths.get(fileName).getFileName().toString();
String filePath = basePath + fileName;
File file = new File(filePath);
if (!file.getCanonicalPath().startsWith(basePath)) {
    throw new SecurityException("Invalid path");
}
```

### Hardcoded Keys

**Vulnerable Code:**
```java
String apiKey = "1234567890abcdef";
String password = "admin123";
```

**Secure Code:**
```java
String apiKey = System.getenv("API_KEY");
String password = keyStore.getPassword("db_password");
```

## Tool Usage

### SonarQube

```bash
# Start SonarQube
docker run -d -p 9000:9000 sonarqube

# Run Scan
sonar-scanner \
  -Dsonar.projectKey=myproject \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000
```

### Semgrep

```bash
# Install
pip install semgrep

# Run Scan
semgrep --config=auto .

# Use Rules
semgrep --config=p/security-audit .
```

### CodeQL

```bash
# Create Database
codeql database create database --language=java --source-root=.

# Run Query
codeql database analyze database security-and-quality.qls --format=sarif-latest
```

## Review Checklist

### Input Validation
- [ ] All user inputs are validated
- [ ] Use whitelist validation
- [ ] Validate data types and ranges
- [ ] Handle special characters

### Output Encoding
- [ ] HTML output encoding
- [ ] URL encoding
- [ ] JavaScript encoding
- [ ] SQL parameterization

### Authentication and Authorization
- [ ] Strong password policies
- [ ] Secure session management
- [ ] Permission verification
- [ ] Multi-factor authentication (MFA)

### Encryption
- [ ] Use strong encryption algorithms
- [ ] Secure key storage
- [ ] Transport encryption
- [ ] Storage encryption

### Error Handling
- [ ] Do not leak sensitive information
- [ ] Unified error responses
- [ ] Log errors
- [ ] Exception handling

## Best Practices

### 1. Secure Coding Standards

- Follow OWASP Top 10
- Use secure coding guidelines
- Code review processes
- Security training

### 2. Automated Tools

- Integrate SAST tools
- CI/CD security checks
- Automated scanning
- Result analysis

### 3. Code Review Process

- Peer reviews
- Security expert reviews
- Regular reviews
- Issue tracking

## Notes

- Combine automated tools with manual review
- Focus on business logic vulnerabilities
- Regularly update tool rules
- Establish a secure coding culture
