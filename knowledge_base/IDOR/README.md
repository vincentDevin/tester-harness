# Insecure Direct Object Reference (IDOR)

## Overview

IDOR occurs when an application uses user-supplied input to directly access objects (database records, files, resources) without verifying that the user is authorized to access them. This leads to horizontal privilege escalation (accessing other users' data) or vertical privilege escalation (accessing admin functions).

## Common IDOR Locations

### URL Path Parameters

```
GET /api/users/1001          -> /api/users/1002
GET /api/orders/5001         -> /api/orders/5002
GET /api/invoices/INV-2024-001 -> /api/invoices/INV-2024-002
GET /files/user1/report.pdf  -> /files/user2/report.pdf
GET /profile/john            -> /profile/admin
```

### Query Parameters

```
GET /api/user?id=1001        -> ?id=1002
GET /download?file_id=100    -> ?file_id=101
GET /receipt?order=5001      -> ?order=5002
GET /statement?account=ACC001 -> ?account=ACC002
```

### POST/PUT Body Parameters

```json
// Change user_id in request body
{"user_id": 1001, "action": "view_profile"}
// -> {"user_id": 1002, "action": "view_profile"}

// Change order_id
{"order_id": 5001, "status": "cancel"}
// -> {"order_id": 5002, "status": "cancel"}
```

### HTTP Headers

```
Cookie: user_id=1001         -> user_id=1002
X-User-ID: 1001             -> X-User-ID: 1002
```

### File References

```
GET /download?file=user_1001_report.pdf -> ?file=user_1002_report.pdf
GET /avatar/1001.jpg                    -> /avatar/1002.jpg
```

## Detection Methodology

### Step 1: Create Two Accounts

Create two test accounts (User A and User B) to test access controls between them.

### Step 2: Map Object References

- Identify all endpoints that use identifiers (numeric IDs, UUIDs, usernames, filenames)
- Log all API calls and note which parameters reference user-specific data
- Check both request and response for identifiers

### Step 3: Swap Identifiers

Using User A's session:
1. Find User B's identifier (from registration, API responses, sequential guessing)
2. Replace User A's identifier with User B's in each request
3. Check if the action succeeds or if access is denied

### Step 4: Test Without Authentication

Repeat the same requests without any authentication token/cookie to test for broken authentication on the same endpoints.

## Parameter Tampering Techniques

### Sequential/Incremental IDs

```
# Increment/decrement numeric IDs
/api/user/100 -> /api/user/101, /api/user/99

# Try common admin IDs
/api/user/1  (often admin)
/api/user/0  (sometimes root/system)
```

### UUID Prediction

```
# UUIDs are not always random
# UUID v1 contains timestamp and MAC address - potentially predictable
# UUID v4 is random but check if the app actually uses v4

# Check UUID version (first digit of 3rd section)
550e8400-e29b-[4]1d4-a716-446655440000  # v4 (random)
550e8400-e29b-[1]1d4-a716-446655440000  # v1 (time-based)

# If UUIDs leak in other responses, collect and use them
# Check API responses, HTML source, JavaScript files for UUIDs
```

### Encoded/Hashed IDs

```
# Base64 encoded IDs
eyJ1c2VyX2lkIjoxMDAxfQ==  -> decode -> {"user_id":1001}
# Modify and re-encode: {"user_id":1002} -> eyJ1c2VyX2lkIjoxMDAyfQ==

# MD5/SHA hashed IDs
# If the hash is of a simple value, try hashing other values
# md5("1001") = b2eb...  ->  md5("1002") = ...

# Hex-encoded IDs
0x3E9 (1001) -> 0x3EA (1002)
```

### Wildcard and Batch Endpoints

```
# Try wildcards
GET /api/users/*
GET /api/users/..
GET /api/users/%00

# Batch/bulk endpoints
GET /api/users?ids=1001,1002,1003
POST /api/users/bulk {"ids": [1001, 1002, 1003]}
```

## GraphQL IDOR

### Query Manipulation

```graphql
# Standard query
query {
  user(id: 1001) {
    name
    email
    address
  }
}

# Change the ID
query {
  user(id: 1002) {
    name
    email
    address
    ssn
    creditCard
  }
}
```

### Nested Object Access

```graphql
# Access related objects through relationships
query {
  order(id: 5001) {
    user {
      id
      email
      orders {
        id
        total
        items { name price }
      }
    }
  }
}
```

### Introspection for Discovery

```graphql
# Discover available queries and fields
{
  __schema {
    queryType { fields { name args { name type { name } } } }
    mutationType { fields { name args { name type { name } } } }
  }
}
```

## API Endpoint IDOR Patterns

### REST API

```
# User-specific endpoints
GET    /api/v1/users/{id}
PUT    /api/v1/users/{id}
DELETE /api/v1/users/{id}
GET    /api/v1/users/{id}/orders
GET    /api/v1/users/{id}/documents

# Resource endpoints
GET    /api/v1/orders/{order_id}
GET    /api/v1/documents/{doc_id}/download
PUT    /api/v1/settings/{setting_id}
```

### Version Switching

```
# Older API versions may lack authorization checks
/api/v2/users/1001  (403 Forbidden)
/api/v1/users/1001  (200 OK - less protected!)

# Or different API paths
/api/users/1001
/internal/users/1001
/admin/api/users/1001
```

### HTTP Method Switching

```
# If GET is blocked, try other methods
GET    /api/users/1002  -> 403
POST   /api/users/1002  -> 200?
PUT    /api/users/1002  -> 200?
PATCH  /api/users/1002  -> 200?
```

## Horizontal vs Vertical Privilege Escalation

### Horizontal (Same Role, Different User)

```
# User A accessing User B's resources
GET /api/users/1001/profile  (User A's profile)
GET /api/users/1002/profile  (User B's profile - unauthorized access)

# Same action, different owner
DELETE /api/posts/500  (User A's post)
DELETE /api/posts/501  (User B's post - unauthorized delete)
```

### Vertical (Escalating to Higher Role)

```
# Regular user accessing admin functions
GET /api/admin/users           (admin endpoint)
GET /api/users?role=admin      (filter for admin data)
PUT /api/users/1001 {"role": "admin"}  (self-promotion)

# Accessing admin-only fields
GET /api/users/1001?fields=all
GET /api/users/1001?include=admin_notes,internal_flags

# Admin panel access
GET /admin/dashboard
GET /api/admin/settings
POST /api/admin/users/delete
```

### Mass Assignment for Escalation

```json
// Update profile with role field
PUT /api/users/1001
{
  "name": "Attacker",
  "email": "attacker@evil.com",
  "role": "admin",
  "is_admin": true,
  "permissions": ["read", "write", "admin"]
}
```

## Common Vulnerable Actions

| Action | Example | Impact |
|--------|---------|--------|
| View profile | `/user/1002` | Data leak |
| Download file | `/download?id=1002` | File access |
| Delete resource | `DELETE /post/1002` | Data destruction |
| Edit resource | `PUT /user/1002` | Data modification |
| View invoice | `/invoice/INV-002` | Financial data |
| Password reset | `/reset?user_id=1002` | Account takeover |
| View messages | `/messages?user=1002` | Privacy breach |
| Export data | `/export?account=1002` | Bulk data leak |

## IDOR Bypass Techniques

### Wrapping IDs

```json
// Integer to string
{"id": "1002"}

// String to integer
{"id": 1002}

// Array
{"id": [1002]}

// JSON object
{"id": {"user_id": 1002}}
```

### HPP (HTTP Parameter Pollution)

```
# Send multiple values
?id=1001&id=1002
?id=1001,1002
```

### Adding Extra Parameters

```
# Adding your user_id alongside target's resource
?order_id=5002&user_id=1001
```

## Detection Tips

- Use Burp Suite's Autorize extension for automated IDOR testing
- Compare responses between two authenticated sessions
- Check for information disclosure in API responses that reveals other users' IDs
- Monitor JavaScript source for API endpoints and hardcoded IDs
- Check mobile app traffic (often uses less-protected API endpoints)

## Tools

- **Autorize** (Burp Extension): Automated authorization testing
- **AuthMatrix** (Burp Extension): Multi-user authorization matrix testing
- **Burp Intruder**: Sequential ID enumeration
- **Postman**: API testing with different authentication contexts
- **ffuf**: Fuzzing object references
