# Tool Configuration File Documentation

## Overview

Each tool has an independent configuration file stored in the `tools/` directory. This approach makes tool configurations clearer, easier to maintain, and manage. The system automatically loads all `.yaml` and `.yml` files in the `tools/` directory.

## Configuration File Format

Each tool configuration file is a YAML file. Below are examples of common security tools:

### Network Scanning Tool (`nmap.yaml`)

```yaml
name: "nmap"
command: "nmap"
args: ["-sT", "-sV", "-sC"]  # Default scan types
enabled: true

short_description: "Network scanning tool for discovering hosts, open ports, and services"

description: |
  Network mapping and port scanning tool used to discover hosts, services, and open ports in a network.
  
  **Main Features:**
  - Host Discovery: Detect active hosts on the network
  - Port Scanning: Identify open ports on target hosts
  - Service Detection: Determine service types and versions running on ports
  - OS Detection: Identify the operating system type of target hosts
  - Vulnerability Detection: Use NSE scripts to detect common vulnerabilities

parameters:
  - name: "target"
    type: "string"
    description: "Target IP address or domain name"
    required: true
    position: 0
    format: "positional"
  
  - name: "ports"
    type: "string"
    description: "Port range, e.g., 1-1000"
    required: false
    flag: "-p"
    format: "flag"
  
  - name: "scan_type"
    type: "string"
    description: "Scan type options, e.g., '-sV -sC'"
    required: false
    format: "positional"
  
  - name: "additional_args"
    type: "string"
    description: "Additional Nmap parameters, e.g., '--script vuln -O'"
    required: false
    format: "positional"
```

### SQL Injection Detection Tool (`sqlmap.yaml`)

```yaml
name: "sqlmap"
command: "sqlmap"
args: []  # No default arguments
enabled: true

short_description: "SQL injection detection and exploitation tool"

description: |
  Automated SQL injection detection and exploitation tool. It can detect SQL injection vulnerabilities in web applications and databases.
  
  **Main Features:**
  - Automatic detection of SQL injection points
  - Database fingerprinting (MySQL, PostgreSQL, Oracle, etc.)
  - Data extraction from databases
  - Password cracking for database users
  - File system access via SQL commands

parameters:
  - name: "target"
    type: "string"
    description: "Target URL with potential injection point"
    required: true
    position: 0
    format: "positional"
  
  - name: "dbms"
    type: "string"
    description: "Database management system (e.g., mysql, postgresql, oracle)"
    required: false
    flag: "--dbms"
    format: "flag"
  
  - name: "technique"
    type: "string"
    description: "SQL injection technique to use (e.g., UNION, boolean-based)"
    required: false
    flag: "--technique"
    format: "flag"
  
  - name: "dump"
    type: "bool"
    description: "Dump database tables"
    required: false
    default: false
    flag: "--dump"
    format: "flag"
  
  - name: "additional_args"
    type: "string"
    description: "Additional sqlmap parameters"
    required: false
    format: "positional"
```

### Web Server Scanner (`nikto.yaml`)

```yaml
name: "nikto"
command: "nikto"
args: []  # No default arguments
enabled: true

short_description: "Web server scanner for security vulnerabilities"

description: |
  Comprehensive web server scanner that tests for common security problems and misconfigurations.
  
  **Main Features:**
  - Tests for dangerous files, outdated software, and server configuration issues
  - Checks for missing security headers
  - Identifies outdated server software versions
  - Detects potential security vulnerabilities
  - Supports multiple output formats

parameters:
  - name: "target"
    type: "string"
    description: "Target URL to scan"
    required: true
    position: 0
    format: "positional"
  
  - name: "port"
    type: "int"
    description: "Port number (default: 80)"
    required: false
    default: 80
    flag: "-p"
    format: "flag"
  
  - name: "output"
    type: "string"
    description: "Output file format (html, xml, csv, etc.)"
    required: false
    flag: "-o"
    format: "flag"
  
  - name: "plugins"
    type: "string"
    description: "Specific plugins to enable (comma-separated)"
    required: false
    flag: "--plugins"
    format: "flag"
  
  - name: "additional_args"
    type: "string"
    description: "Additional Nikto parameters"
    required: false
    format: "positional"
```

### Web Directory Scanner (`dirb.yaml`)

```yaml
name: "dirb"
command: "dirb"
args: []  # No default arguments
enabled: true

short_description: "Web directory and file brute-forcing tool"

description: |
  Fast web directory and file brute-forcing tool using wordlists to discover hidden directories and files.
  
  **Main Features:**
  - Brute-force discovery of web directories and files
  - Supports multiple output formats
  - Can use custom wordlists
  - Parallel request support for faster scanning
  - HTTP method customization

parameters:
  - name: "target"
    type: "string"
    description: "Target URL to scan"
    required: true
    position: 0
    format: "positional"
  
  - name: "wordlist"
    type: "string"
    description: "Path to wordlist file (default: /usr/share/dirb/wordlists/common.txt)"
    required: false
    flag: "-w"
    format: "flag"
  
  - name: "extensions"
    type: "string"
    description: "File extensions to check (comma-separated, e.g., php,asp,jsp)"
    required: false
    flag: "-x"
    format: "flag"
  
  - name: "threads"
    type: "int"
    description: "Number of parallel threads (default: 10)"
    required: false
    default: 10
    flag: "-t"
    format: "flag"
  
  - name: "additional_args"
    type: "string"
    description: "Additional dirb parameters"
    required: false
    format: "positional"
```

### Command Execution Tool (`exec.yaml`)

```yaml
name: "exec"
command: "bash"
args: ["-c"]  # Default argument for command execution
enabled: true

short_description: "System command execution tool"

description: |
  Executes shell commands on the target system. Use with caution as it can execute arbitrary code.
  
  **Main Features:**
  - Execute arbitrary shell commands
  - Capture command output
  - Support for complex command chains
  - Environment variable injection
  
  **⚠️ Security Warning:** This tool can execute arbitrary code on the target system. Only use in authorized environments with proper permissions.

parameters:
  - name: "command"
    type: "string"
    description: "Shell command to execute"
    required: true
    position: 0
    format: "positional"
  
  - name: "timeout"
    type: "int"
    description: "Command execution timeout in seconds (default: 30)"
    required: false
    default: 30
    flag: "--timeout"
    format: "flag"
  
  - name: "shell"
    type: "string"
    description: "Shell interpreter to use (e.g., bash, sh, zsh)"
    required: false
    default: "bash"
    flag: "--shell"
    format: "flag"
  
  - name: "additional_args"
    type: "string"
    description: "Additional execution parameters"
    required: false
    format: "positional"
```

## Adding New Tools

To add a new tool, create a new YAML file in the `tools/` directory, for example `my_tool.yaml`:

```yaml
name: "my_tool"
command: "my-command"
args: ["--default-arg"]  # Fixed parameters (optional)
enabled: true

# Short description (recommended) - used in tool list to reduce token consumption
short_description: "One-sentence explanation of tool purpose"

# Detailed description - used for tool documentation and AI understanding
description: |
  Detailed tool description, supporting multi-line text and Markdown format.
  
  **Main Features:**
  - Feature 1
  - Feature 2
  
  **Use Cases:**
  - Scenario 1
  - Scenario 2

parameters:
