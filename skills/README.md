# Skills System User Guide

## Overview

The Skills system allows you to configure professional knowledge and skill documentation for roles. When a role executes tasks, the system adds skill names to the system prompt as recommended prompts, and AI agents can retrieve detailed skill content on demand using the `read_skill` tool.

## Skills Structure

Each skill is a directory containing a `SKILL.md` file:

```
skills/
├── sql-injection-testing/
│   └── SKILL.md
├── xss-testing/
│   └── SKILL.md
└── ...
```

## SKILL.md Format

The SKILL.md file supports YAML front matter format (optional):

```markdown
---
name: skill-name
description: Brief description of the skill
version: 1.0.0
---

# Skill Title

Here is the detailed content of the skill, which can include:
- Testing methods
- Tool usage
- Best practices
- Example code
- Etc...
```

If front matter is not used, the entire file content will be treated as the skill content.

## Configuring Skills in Roles

Add a `skills` field to the role configuration file:

```yaml
name: Penetration Testing
description: Professional penetration testing expert
user_prompt: You are a professional cybersecurity penetration testing expert...
tools:
  - nmap
  - sqlmap
  - burpsuite
skills:
  - sql-injection-testing
  - xss-testing
enabled: true
```

The `skills` field is an array of strings, where each string is the name of a skill directory.

## How It Works

1. **Loading Phase**: Upon system startup, all skill directories under the `skills_dir` are scanned.
2. **Execution Phase**: When executing tasks using a role:
   - The system adds the skill names configured for the role to the system prompt as recommended prompts.
   - **Note**: Detailed content of skills is not automatically injected into the system prompt.
   - AI agents must proactively call the `read_skill` tool to retrieve detailed skill content based on task requirements.
3. **On-Demand Access**: AI can access skills via the following tools:
   - `list_skills`: Retrieves a list of all available skills.
   - `read_skill`: Reads the detailed content of a specified skill.

This allows AI to autonomously call relevant skills during task execution to acquire professional knowledge as needed. Even if a role does not have skills configured, AI can still access any available skill on demand through these tools.

## Example Skills

### sql-injection-testing

Includes professional methods, tool usage, and bypass techniques for SQL injection testing.

### xss-testing

Includes various types of XSS testing, payloads, and bypass techniques.

## Creating Custom Skills

1. Create a new directory under `skills`, e.g., `my-skill`.
2. Create a `SKILL.md` file in that directory.
3. Write the skill content.
4. Add the skill name to the role configuration.

```bash
mkdir -p skills/my-skill
cat > skills/my-skill/SKILL.md << 'EOF'
---
name: my-skill
description: My custom skill
---

# My Custom Skill

Here is the skill content...
EOF
```

## Notes

- **Important**: Detailed content of skills is not automatically injected into the system prompt; only skill names are added as prompts.
- AI agents must proactively retrieve skill content via the `read_skill` tool, which saves tokens and improves flexibility.
- Skill content should be clear and structured for easy AI comprehension.
- Code examples and command examples can be included.
- It is recommended that each skill focuses on a specific domain or capability.
- It is advisable to provide a clear `description` in the YAML front matter of the skill to help AI determine whether to read it.

## Configuration

Configure the skills directory in `config.yaml`:

```yaml
skills_dir: skills  # Relative to the configuration file location
```

If not configured, the default `skills` directory is used.
