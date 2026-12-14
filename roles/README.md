# Role Configuration File Description

This directory contains all role configuration files. Each role defines the AI's behavior patterns, available tools, and skills.

## Creating a New Role

When creating a new role, create a YAML file in the `roles/` directory with the following format:

**Method 1: Explicitly Specify Tool List (Recommended)**
```yaml
name: Role Name
description: Role Description
user_prompt: User prompt (appended before user messages to guide AI behavior)
icon: "Icon (optional)"
tools:
    # Add your required tools...
    # ⚠️ Important: It is recommended to include the following 5 built-in MCP tools
    - record_vulnerability
    - list_knowledge_risk_types
    - search_knowledge_base
    - list_skills
    - read_skill
enabled: true
```

**Method 2: Do Not Set the `tools` Field (Use All Enabled Tools)**
```yaml
name: Role Name
description: Role Description
user_prompt: User prompt (appended before user messages to guide AI behavior)
icon: "Icon (optional)"
# If the tools field is not set, all tools enabled in MCP management will be used by default
enabled: true
```

## ⚠️ Important Reminder: Built-in MCP Tools

**If you set the `tools` field, ensure the following 5 built-in MCP tools are included in the list:**

1. **`record_vulnerability`** - Vulnerability management tool for recording discovered vulnerabilities
2. **`list_knowledge_risk_types`** - Knowledge base tool to list available risk types
3. **`search_knowledge_base`** - Knowledge base tool to search knowledge base content
4. **`list_skills`** - Skills tool to list available skills
5. **`read_skill`** - Skills tool to read skill details

These built-in tools are core system functions. It is recommended that all roles include them to ensure:
- Ability to record and manage discovered vulnerabilities
- Ability to access the knowledge base for security testing information
- Ability to view and use available security testing skills

**Note**: If the `tools` field is not set, the system will default to using all tools enabled in MCP management (including these 5 built-in tools). However, to explicitly control the scope of tools available to a role, it is recommended to explicitly set the `tools` field.

## Role Configuration Field Descriptions

- **name**: Role name (required)
- **description**: Role description (required)
- **user_prompt**: User prompt, appended before user messages to guide the AI in adopting specific testing methods and focus areas (optional)
- **icon**: Role icon, supports Unicode emojis (optional)
- **tools**: Tool list specifying the tools available to this role (optional)
  - **If the `tools` field is not set**: All tools enabled in MCP management will be selected by default
  - **If the `tools` field is set**: Only the tools specified in the list will be used (it is recommended to include at least the 5 built-in tools)
- **skills**: Skill list specifying the skills associated with this role (optional)
- **enabled**: Whether this role is enabled (required, true/false)

## Examples

Refer to other role files in this directory, such as `Penetration Testing.yaml`, `Web Application Scanning.yaml`, etc.
