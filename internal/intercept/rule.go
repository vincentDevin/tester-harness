// Package intercept holds the operator's standing allow/ask/deny rules for
// tool calls and the commands inside them.
package intercept

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Action is what a matching rule does with a call.
type Action string

const (
	// Allow lets the matching call run.
	Allow Action = "allow"
	// Ask holds the call for an operator decision.
	Ask Action = "ask"
	// Deny refuses the matching call.
	Deny Action = "deny"
)

// MatchType selects how Pattern is read.
//   - tool: a glob on the tool name (path.Match syntax).
//   - argv: a JSON array of leading tokens: the program, then its
//     subcommands, for example ["git","push"].
//   - regex: an RE2 expression searched in the full command line.
type MatchType string

const (
	// MatchTool matches a tool name by glob.
	MatchTool MatchType = "tool"
	// MatchArgv matches the leading command tokens exactly.
	MatchArgv MatchType = "argv"
	// MatchRegex searches an RE2 expression in the command line.
	MatchRegex MatchType = "regex"
)

// Rule is one standing rule. Enabled rules are evaluated by ascending
// Priority, engagement-specific before global at equal priority, then by ID;
// the first match decides.
type Rule struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Priority int    `json:"priority"`
	// EngagementID limits the rule to one engagement; nil applies it to all.
	EngagementID *int64    `json:"engagement_id,omitempty"`
	MatchType    MatchType `json:"match_type"`
	Pattern      string    `json:"pattern"`
	Action       Action    `json:"action"`
	// Reason is shown to the agent when the rule asks or denies.
	Reason    string    `json:"reason,omitempty"`
	BuiltIn   bool      `json:"built_in"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("invalid intercept rule")

const (
	// MaxPriority is the highest priority a rule may carry.
	MaxPriority   = 1_000_000
	maxNameLen    = 200
	maxReasonLen  = 1000
	maxGlobLen    = 200
	maxRegexLen   = 1024
	maxArgvTokens = 8
	maxTokenLen   = 200
)

// Validate reports the first reason r cannot be stored.
func (r Rule) Validate() error {
	if n := strings.TrimSpace(r.Name); n == "" || len(n) > maxNameLen {
		return invalid("name must be 1 to %d characters", maxNameLen)
	}
	if r.Priority < 0 || r.Priority > MaxPriority {
		return invalid("priority must be between 0 and %d", MaxPriority)
	}
	switch r.Action {
	case Allow, Ask, Deny:
	default:
		return invalid("action %q is not allow, ask or deny", r.Action)
	}
	if len(r.Reason) > maxReasonLen {
		return invalid("reason is longer than %d characters", maxReasonLen)
	}
	if r.EngagementID != nil && *r.EngagementID <= 0 {
		return invalid("engagement_id must be positive")
	}
	return ValidatePattern(r.MatchType, r.Pattern)
}

// ValidatePattern checks pattern against the syntax of match type t.
func ValidatePattern(t MatchType, pattern string) error {
	switch t {
	case MatchTool:
		return validateToolGlob(pattern)
	case MatchArgv:
		_, err := ParseArgvPattern(pattern)
		return err
	case MatchRegex:
		_, err := CompileRegex(pattern)
		return err
	default:
		return invalid("match_type %q is not tool, argv or regex", t)
	}
}

func validateToolGlob(pattern string) error {
	if pattern == "" || len(pattern) > maxGlobLen {
		return invalid("a tool pattern must be 1 to %d characters", maxGlobLen)
	}
	if strings.IndexFunc(pattern, unicode.IsSpace) >= 0 {
		return invalid("tool pattern %q contains whitespace", pattern)
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return invalid("tool pattern %q is not a valid glob", pattern)
	}
	return nil
}

// ParseArgvPattern decodes an argv pattern: a JSON array of 1 to 8 tokens.
// The first is a program name without a path; none is empty, starts with '-',
// or holds whitespace, a quote, a backslash or a shell metacharacter. Flags
// sit at no fixed position, so a rule about a flag is a regex rule.
func ParseArgvPattern(pattern string) ([]string, error) {
	var tokens []string
	if err := json.Unmarshal([]byte(pattern), &tokens); err != nil {
		return nil, invalid(`an argv pattern is a JSON array of strings, for example ["git","push"]`)
	}
	if len(tokens) == 0 || len(tokens) > maxArgvTokens {
		return nil, invalid("an argv pattern has 1 to %d tokens, got %d", maxArgvTokens, len(tokens))
	}
	for i, tok := range tokens {
		switch {
		case tok == "" || len(tok) > maxTokenLen:
			return nil, invalid("argv token %d must be 1 to %d characters", i+1, maxTokenLen)
		case strings.HasPrefix(tok, "-"):
			return nil, invalid("argv token %q is a flag; match flags with a regex rule", tok)
		case strings.ContainsAny(tok, ";&|<>`$()'\"\\*?[]{}") || strings.IndexFunc(tok, unicode.IsSpace) >= 0:
			return nil, invalid("argv token %q contains whitespace, a quote or a shell metacharacter", tok)
		case i == 0 && strings.Contains(tok, "/"):
			return nil, invalid("argv token %q: the first token is a program name without a path", tok)
		}
	}
	return tokens, nil
}

// CompileRegex compiles a regex rule's pattern.
func CompileRegex(pattern string) (*regexp.Regexp, error) {
	if pattern == "" || len(pattern) > maxRegexLen {
		return nil, invalid("a regex pattern must be 1 to %d characters", maxRegexLen)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, invalid("regex does not compile: %v", err)
	}
	return re, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}
