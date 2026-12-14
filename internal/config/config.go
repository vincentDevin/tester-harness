// Package config loads and holds the server's YAML configuration. Load reads
// the root config plus any tool and role definitions from their configured
// directories, and the resulting Config exposes concurrency-safe snapshots and
// mutators for the role map and OpenAI settings that may change at runtime.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/ticket"

	"gopkg.in/yaml.v3"
)

// Config is the server configuration loaded from YAML.
type Config struct {
	// Warnings are files Load skipped (a tool or role definition that failed
	// to load), for the caller to log; Load never prints.
	Warnings []string `yaml:"-" json:"-"`

	Version  string         `yaml:"version,omitempty" json:"version,omitempty"`
	Server   ServerConfig   `yaml:"server"`
	Log      LogConfig      `yaml:"log"`
	MCP      MCPConfig      `yaml:"mcp"`
	OpenAI   OpenAIConfig   `yaml:"-"`
	Security SecurityConfig `yaml:"security"`
	Sandbox  sandbox.Config `yaml:"sandbox,omitempty"`

	Sandboxes map[string]sandbox.Config `yaml:"sandboxes,omitempty" json:"sandboxes,omitempty"`
	Database  DatabaseConfig            `yaml:"database"`
	Knowledge KnowledgeConfig           `yaml:"knowledge,omitempty"`

	Detection DetectionConfig       `yaml:"detection,omitempty" json:"detection,omitempty"`
	RolesDir  string                `yaml:"roles_dir,omitempty" json:"roles_dir,omitempty"`
	Roles     map[string]RoleConfig `yaml:"roles,omitempty" json:"roles,omitempty"`
	SkillsDir string                `yaml:"skills_dir,omitempty" json:"skills_dir,omitempty"`

	// Trackers are the issue trackers findings can be filed to as tickets.
	Trackers []ticket.Config `yaml:"trackers,omitempty" json:"trackers,omitempty"`
	// ConsoleURL is the console's address as a ticket's readers reach it; a
	// ticket links back to its finding there. Unset, tickets carry no link.
	ConsoleURL string `yaml:"console_url,omitempty" json:"console_url,omitempty"`

	rolesMu sync.RWMutex

	openaiPtr atomic.Pointer[OpenAIConfig]
	openaiMu  sync.Mutex
}

// SetOpenAI replaces the runtime OpenAI settings atomically.
func (c *Config) SetOpenAI(o OpenAIConfig) {
	c.openaiMu.Lock()
	defer c.openaiMu.Unlock()
	c.OpenAI = o
	c.openaiPtr.Store(&o)
}

// OpenAISnapshot returns a copy of the current OpenAI settings.
func (c *Config) OpenAISnapshot() *OpenAIConfig {
	if p := c.openaiPtr.Load(); p != nil {
		return p
	}
	o := c.OpenAI
	return &o
}

// ServerConfig is the HTTP listener address.
type ServerConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

// LogConfig selects the logger level and output.
type LogConfig struct {
	Level  string `yaml:"level"`
	Output string `yaml:"output"`
}

// MCPConfig is the MCP listener and enable switch.
type MCPConfig struct {
	Enabled bool   `yaml:"enabled"`
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
}

// OpenAIConfig holds OpenAI-compatible endpoint settings.
type OpenAIConfig struct {
	APIKey         string `yaml:"api_key" json:"api_key"`
	BaseURL        string `yaml:"base_url" json:"base_url"`
	Model          string `yaml:"model" json:"model"`
	MaxTotalTokens int    `yaml:"max_total_tokens,omitempty" json:"max_total_tokens,omitempty"`

	EnablePromptCaching bool `yaml:"enable_prompt_caching,omitempty" json:"enable_prompt_caching,omitempty"`
}

// SecurityConfig names the enabled tools and their source directory.
type SecurityConfig struct {
	Tools               []ToolConfig `yaml:"tools,omitempty"`
	ToolsDir            string       `yaml:"tools_dir,omitempty"`
	ToolDescriptionMode string       `yaml:"tool_description_mode,omitempty"`
}

// DatabaseConfig is the Postgres connection string.
type DatabaseConfig struct {
	DSN string `yaml:"dsn,omitempty"`
}

// DetectionConfig configures the detection SIEM source.
type DetectionConfig struct {
	Wazuh WazuhConfig `yaml:"wazuh,omitempty" json:"wazuh,omitempty"`
}

// WazuhConfig configures the Wazuh connector.
type WazuhConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`

	SaltPrefix string `yaml:"salt_prefix,omitempty" json:"salt_prefix,omitempty"`
}

// ToolConfig is one tool definition.
type ToolConfig struct {
	Name             string            `yaml:"name"`
	Aliases          []string          `yaml:"aliases,omitempty"`
	Command          string            `yaml:"command"`
	Args             []string          `yaml:"args,omitempty"`
	ShortDescription string            `yaml:"short_description,omitempty"`
	Description      string            `yaml:"description"`
	Enabled          bool              `yaml:"enabled"`
	Parameters       []ParameterConfig `yaml:"parameters,omitempty"`
	AllowedExitCodes []int             `yaml:"allowed_exit_codes,omitempty"`
	Opsec            *OpsecConfig      `yaml:"opsec,omitempty"`
	// TouchesTarget false marks a tool that never sends anything to a target
	// (local analysis), so it may run with no engagement bound. Absent means
	// it touches targets.
	TouchesTarget *bool `yaml:"touches_target,omitempty"`

	// Passive marks a tool that talks only to third-party sources (passive
	// recon), never to the target. It still needs an engagement, and it may
	// run while the engagement's Rules of Engagement are unsigned.
	Passive bool `yaml:"passive,omitempty"`
	// RequiresRoEClass names a dangerous class the operator must permit in the signed RoE.
	RequiresRoEClass string `yaml:"requires_roe_class,omitempty"`
}

// ReachesTargets reports whether the tool may send traffic to a target. Tools
// are assumed to unless they declare touches_target: false.
func (t ToolConfig) ReachesTargets() bool {
	return t.TouchesTarget == nil || *t.TouchesTarget
}

// OpsecConfig is optional, curated per-tool opsec metadata (B2). It is additive
// and default-off: absent means the tool is unannotated and the opsec layer
// leaves it untouched.
type OpsecConfig struct {
	// Noise is the tool's relative footprint: high | medium | low. Advisory —
	// surfaced to the operator/brain for reasoning, not enforced.
	Noise string `yaml:"noise,omitempty"`
	// UAFlag is the flag used to set a custom User-Agent, e.g. "-useragent",
	// "--user-agent", or "-H" for header-style tools. Empty means the tool has
	// no UA knob and normalization skips it.
	UAFlag string `yaml:"ua_flag,omitempty"`
	// UATemplate renders the flag's value; "{ua}" is replaced with the User-Agent.
	// Defaults to "{ua}". Header-style tools use e.g. "User-Agent: {ua}".
	UATemplate string `yaml:"ua_template,omitempty"`
}

// ParameterConfig describes one tool parameter.
type ParameterConfig struct {
	Name        string      `yaml:"name"`
	Type        string      `yaml:"type"`
	Description string      `yaml:"description"`
	Required    bool        `yaml:"required,omitempty"`
	Default     interface{} `yaml:"default,omitempty"`
	Flag        string      `yaml:"flag,omitempty"`
	Position    *int        `yaml:"position,omitempty"`
	Format      string      `yaml:"format,omitempty"`
	Template    string      `yaml:"template,omitempty"`
	Delimiter   string      `yaml:"delimiter,omitempty"`
	Options     []string    `yaml:"options,omitempty"`
	Items       string      `yaml:"items,omitempty"`
	Sensitive   bool        `yaml:"sensitive,omitempty"`
	// Min and Max bound a numeric parameter; the executor refuses a call
	// outside them.
	Min *float64 `yaml:"min,omitempty"`
	Max *float64 `yaml:"max,omitempty"`
}

// Load reads the configuration file and its tool and role directories.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	if cfg.Security.ToolsDir != "" {
		configDir := filepath.Dir(path)
		toolsDir := cfg.Security.ToolsDir

		if !filepath.IsAbs(toolsDir) {
			toolsDir = filepath.Join(configDir, toolsDir)
		}

		tools, warnings, err := LoadToolsFromDir(toolsDir)
		if err != nil {
			return nil, fmt.Errorf("failed to load tool configs from directory: %w", err)
		}
		cfg.Warnings = append(cfg.Warnings, warnings...)

		existingTools := make(map[string]bool)
		for _, tool := range tools {
			existingTools[tool.Name] = true
		}

		for _, tool := range cfg.Security.Tools {
			if !existingTools[tool.Name] {
				tools = append(tools, tool)
			}
		}

		cfg.Security.Tools = tools
	}

	if cfg.RolesDir != "" {
		configDir := filepath.Dir(path)
		rolesDir := cfg.RolesDir

		if !filepath.IsAbs(rolesDir) {
			rolesDir = filepath.Join(configDir, rolesDir)
		}

		roles, warnings, err := LoadRolesFromDir(rolesDir)
		if err != nil {
			return nil, fmt.Errorf("failed to load role configs from directory: %w", err)
		}
		cfg.Warnings = append(cfg.Warnings, warnings...)

		cfg.Roles = roles
	} else if cfg.Roles == nil {
		cfg.Roles = make(map[string]RoleConfig)
	}

	cfg.SetOpenAI(cfg.OpenAI)

	return &cfg, nil
}

// LoadToolsFromDir loads every tool definition in dir. A file that fails to
// load is skipped and described in warnings; a missing dir holds no tools.
func LoadToolsFromDir(dir string) (tools []ToolConfig, warnings []string, err error) {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return tools, nil, nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read tools directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}

		filePath := filepath.Join(dir, name)
		tool, err := LoadToolFromFile(filePath)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped tool file %s: %v", filePath, err))
			continue
		}

		tools = append(tools, *tool)
	}

	return tools, warnings, nil
}

// LoadToolFromFile reads one tool definition.
func LoadToolFromFile(path string) (*ToolConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var tool ToolConfig
	if err := yaml.Unmarshal(data, &tool); err != nil {
		return nil, fmt.Errorf("failed to parse tool config: %w", err)
	}

	if tool.Name == "" {
		return nil, fmt.Errorf("tool name cannot be empty")
	}
	if tool.Command == "" {
		return nil, fmt.Errorf("tool command cannot be empty")
	}

	return &tool, nil
}

// LoadRolesFromDir loads every role definition in dir, keyed by name (the
// file's stem when the role names none). A file that fails to load, or whose
// role ends up with no name, is skipped and described in warnings.
func LoadRolesFromDir(dir string) (roles map[string]RoleConfig, warnings []string, err error) {
	roles = make(map[string]RoleConfig)

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return roles, nil, nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read roles directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}

		filePath := filepath.Join(dir, name)
		role, err := LoadRoleFromFile(filePath)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped role file %s: %v", filePath, err))
			continue
		}

		roleName := strings.TrimSpace(role.Name)
		if roleName == "" {
			roleName = strings.TrimSuffix(strings.TrimSuffix(name, ".yaml"), ".yml")
		}
		if roleName == "" {
			warnings = append(warnings, fmt.Sprintf("skipped role file %s: the role has no name and the file name gives none", filePath))
			continue
		}
		role.Name = roleName

		roles[roleName] = *role
	}

	return roles, warnings, nil
}

// LoadRoleFromFile reads one role definition.
func LoadRoleFromFile(path string) (*RoleConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var role RoleConfig
	if err := yaml.Unmarshal(data, &role); err != nil {
		return nil, fmt.Errorf("failed to parse role config: %w", err)
	}

	if role.Icon != "" {
		icon := role.Icon

		icon = strings.Trim(icon, `"`)

		if len(icon) >= 3 && icon[0] == '\\' {
			if icon[1] == 'U' && len(icon) >= 10 {

				if codePoint, err := strconv.ParseInt(icon[2:10], 16, 32); err == nil {
					role.Icon = string(rune(codePoint))
				}
			} else if icon[1] == 'u' && len(icon) >= 6 {

				if codePoint, err := strconv.ParseInt(icon[2:6], 16, 32); err == nil {
					role.Icon = string(rune(codePoint))
				}
			}
		}
	}

	if role.Name == "" {

		baseName := filepath.Base(path)
		role.Name = strings.TrimSuffix(strings.TrimSuffix(baseName, ".yaml"), ".yml")
	}

	return &role, nil
}

// KnowledgeConfig configures the knowledge base.
type KnowledgeConfig struct {
	Enabled   bool            `yaml:"enabled" json:"enabled"`
	BasePath  string          `yaml:"base_path" json:"base_path"`
	Embedding EmbeddingConfig `yaml:"embedding" json:"embedding"`
	Retrieval RetrievalConfig `yaml:"retrieval" json:"retrieval"`
}

// EmbeddingConfig configures embeddings.
type EmbeddingConfig struct {
	Provider string `yaml:"provider" json:"provider"`
	Model    string `yaml:"model" json:"model"`
	BaseURL  string `yaml:"base_url" json:"base_url"`
	APIKey   string `yaml:"api_key" json:"api_key"`
}

// RetrievalConfig configures knowledge retrieval.
type RetrievalConfig struct {
	TopK                int     `yaml:"top_k" json:"top_k"`
	SimilarityThreshold float64 `yaml:"similarity_threshold" json:"similarity_threshold"`
	HybridWeight        float64 `yaml:"hybrid_weight" json:"hybrid_weight"`
}

// RolesConfig is the on-disk roles file shape.
type RolesConfig struct {
	Roles map[string]RoleConfig `yaml:"roles,omitempty" json:"roles,omitempty"`
}

// RoleTargetContextConfig is a role’s default target context.
type RoleTargetContextConfig struct {
	Enabled          bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Categories       []string `yaml:"categories,omitempty" json:"categories,omitempty"`
	MaxFindings      int      `yaml:"max_findings,omitempty" json:"max_findings,omitempty"`
	SeverityPriority []string `yaml:"severity_priority,omitempty" json:"severity_priority,omitempty"`
}

// RoleConfig is one role: its display identity and allowed tools.
type RoleConfig struct {
	Name          string                  `yaml:"name" json:"name"`
	Description   string                  `yaml:"description" json:"description"`
	UserPrompt    string                  `yaml:"user_prompt" json:"user_prompt"`
	Icon          string                  `yaml:"icon,omitempty" json:"icon,omitempty"`
	Tools         []string                `yaml:"tools,omitempty" json:"tools,omitempty"`
	MCPs          []string                `yaml:"mcps,omitempty" json:"mcps,omitempty"`
	Skills        []string                `yaml:"skills,omitempty" json:"skills,omitempty"`
	WorkflowPath  string                  `yaml:"workflow_path,omitempty" json:"workflow_path,omitempty"`
	TargetContext RoleTargetContextConfig `yaml:"target_context,omitempty" json:"target_context,omitempty"`
	Enabled       bool                    `yaml:"enabled" json:"enabled"`
	// Opsec names the opsec posture preset bound to a client-agent in this role
	// (off | normal | stealth | paranoid). Empty = off. A global HARNESS_OPSEC
	// supersedes it. (B2)
	Opsec string `yaml:"opsec,omitempty" json:"opsec,omitempty"`
}

// GetRole returns a role by name.
func (c *Config) GetRole(name string) (RoleConfig, bool) {
	c.rolesMu.RLock()
	defer c.rolesMu.RUnlock()
	r, ok := c.Roles[name]
	return r, ok
}

// RolesSnapshot returns a copy of the role map.
func (c *Config) RolesSnapshot() map[string]RoleConfig {
	c.rolesMu.RLock()
	defer c.rolesMu.RUnlock()
	out := make(map[string]RoleConfig, len(c.Roles))
	for k, v := range c.Roles {
		out[k] = v
	}
	return out
}

// SetRole adds or replaces a role.
func (c *Config) SetRole(name string, rc RoleConfig) {
	c.rolesMu.Lock()
	defer c.rolesMu.Unlock()
	if c.Roles == nil {
		c.Roles = make(map[string]RoleConfig)
	}
	c.Roles[name] = rc
}

// DeleteRoleEntry removes a role.
func (c *Config) DeleteRoleEntry(name string) {
	c.rolesMu.Lock()
	defer c.rolesMu.Unlock()
	delete(c.Roles, name)
}

// RoleTools returns the role’s allowed tool names, or nil when unrestricted.
func (c *Config) RoleTools(name string) []string {
	c.rolesMu.RLock()
	defer c.rolesMu.RUnlock()
	if r, ok := c.Roles[name]; ok {
		return r.Tools
	}
	return nil
}

// RolePosture returns the opsec posture preset bound to a role, or "".
func (c *Config) RolePosture(name string) string {
	c.rolesMu.RLock()
	defer c.rolesMu.RUnlock()
	if r, ok := c.Roles[name]; ok {
		return r.Opsec
	}
	return ""
}

// RoleTargetContext returns the role’s target context.
func (c *Config) RoleTargetContext(name string) RoleTargetContextConfig {
	c.rolesMu.RLock()
	defer c.rolesMu.RUnlock()
	return c.Roles[name].TargetContext
}
