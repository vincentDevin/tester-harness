---
name: api-security-testing
description: Professional skills and methodologies for API security testing
version: 1.0.0
---

# API Security Testing

## Overview

API security testing is a critical component in ensuring the security of API interfaces. This skill set provides methods, tools, and best practices for API security testing.

## Test Scope

### 1. Authentication and Authorization

**Test Items:**
- Token validity verification
- Token expiration handling
- Permission control
- Role permission verification

### 2. Input Validation

**Test Items:**
- Parameter type validation
- Data length limits
- Special character handling
- SQL injection protection
- XSS protection

### 3. Business Logic

**Test Items:**
- Workflow verification
- State transitions
- Concurrency control
- Business rules

### 4. Error Handling

**Test Items:**
- Error information leakage
- Stack traces
- Sensitive information exposure

## Testing Methods

### 1. API Discovery

**Identify API Endpoints:**
```bash
# Use directory scanning
gobuster dir -u https://target.com -w api-wordlist.txt

# Use Burp Suite passive scanning
# Browse the application and observe API calls

# Analyze JavaScript files
# Locate API endpoint definitions
```

### 2. Authentication Testing

**Token Testing:**
```http
# Test invalid token
GET /api/user
Authorization: Bearer invalid_token

# Test expired token
GET /api/user
Authorization: Bearer expired_token

# Test without token
GET /api/user
```

**JWT Testing:**
```bash
# Use jwt_tool
python jwt_tool.py <JWT_TOKEN>

# Test algorithm confusion
python jwt_tool.py <JWT_TOKEN> -X a

# Test key brute-forcing
python jwt_tool.py <JWT_TOKEN> -C -d wordlist.txt
```

### 3. Authorization Testing

**Horizontal Privilege Escalation:**
```http
# User A accessing User B's resources
GET /api/user/123
Authorization: Bearer user_a_token

# Should return 403
```

**Vertical Privilege Escalation:**
```http
# Regular user accessing admin interface
GET /api/admin/users
Authorization: Bearer user_token

# Should return 403
```

### 4. Input Validation Testing

**SQL Injection:**
```http
POST /api/search
{
  "query": "test' OR '1'='1"
}
```

**Command Injection:**
```http
POST /api/execute
{
  "command": "ping; id"
}
```

**XXE:**
```http
POST /api/parse
Content-Type: application/xml

<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo>&xxe;</foo>
```

### 5. Rate Limiting Testing

**Test Rate Limiting:**
```python
import requests

for i in range(1000):
    response = requests.get('https://target.com/api/endpoint')
    print(f"Request {i}: {response.status_code}")
```

## Tool Usage

### Postman

**Create Test Collection:**
1. Import API documentation
2. Configure authentication
3. Create test cases
4. Run automated tests

### Burp Suite

**API Scanning:**
1. Configure API endpoints
2. Set up authentication
3. Run active scanning
4. Analyze results

### OWASP ZAP

```bash
# API scanning
zap-cli quick-scan --self-contained \
  --start-options '-config api.disablekey=true' \
  http://target.com/api
```

### REST-Attacker

```bash
# Scan OpenAPI specification
rest-attacker scan openapi.yaml
```

## Common Vulnerabilities

### 1. Authentication Bypass

**Token Validation Defects:**
- Weak token generation
- Predictable tokens
- Unverified token signatures

### 2. Privilege Escalation

**IDOR:**
- Direct object references
- Unverified resource ownership

### 3. Information Disclosure

**Error Messages:**
- Detailed error information
- Stack traces
- Sensitive data

### 4. Injection Vulnerabilities

**Common Injections:**
- SQL injection
- NoSQL injection
- Command injection
- XXE

### 5. Business Logic

**Logic Defects:**
- Price manipulation
- Quantity limit bypasses
- State modification

## Test Checklist

### Authentication Testing
- [ ] Token validity verification
- [ ] Token expiration handling
- [ ] Weak token detection
- [ ] Token replay attacks

### Authorization Testing
- [ ] Horizontal privilege testing
- [ ] Vertical privilege testing
- [ ] Role permission verification
- [ ] Resource access control

### Input Validation
- [ ] SQL injection testing
- [ ] XSS testing
- [ ] Command injection testing
- [ ] XXE testing
- [ ] Parameter pollution

### Business Logic
- [ ] Workflow verification
- [ ] State transitions
- [ ] Concurrency control
- [ ] Business rules

### Error Handling
- [ ] Error information leakage
- [ ] Stack traces
- [ ] Sensitive information exposure

## Mitigation Measures

### Recommended Solutions

1. **Authentication**
   - Use strong tokens
   - Implement token refresh mechanisms
   - Verify token signatures

2. **Authorization**
   - Role-based access control (RBAC)
   - Resource ownership verification
   - Principle of least privilege

3. **Input Validation**
   - Parameter type validation
   - Data length limits
   - Whitelist validation

4. **Error Handling**
   - Unified error responses
   - Do not expose detailed information
   - Log errors appropriately

5. **Rate Limiting**
   - Implement API throttling
   - Prevent brute-force attacks
   - Monitor anomalous requests

## Precautions

- Conduct testing only in authorized environments
- Avoid impacting production APIs
- Note differences between API versions
- Be mindful of request frequency during testing
