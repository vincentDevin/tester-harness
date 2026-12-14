// Package redact masks secrets out of tool inputs and output before they are
// logged or persisted. A Redactor, built from the tool configs, masks parameters
// and flags marked sensitive in argument maps and argv; package helpers
// additionally scrub credential-named keys and known secret shapes (PEM keys,
// JWTs, bearer tokens, AWS keys, key=value pairs) from free text.
package redact

import (
	"encoding/json"
	"regexp"
	"strings"

	"tester-harness/internal/config"
)

const Mask = "[REDACTED]"

type Redactor struct {
	sensitiveNames map[string]map[string]struct{}

	sensitiveFlags map[string]map[string]struct{}
}

func New(tools []config.ToolConfig) *Redactor {
	r := &Redactor{
		sensitiveNames: make(map[string]map[string]struct{}),
		sensitiveFlags: make(map[string]map[string]struct{}),
	}
	for _, t := range tools {
		for _, p := range t.Parameters {
			if !p.Sensitive {
				continue
			}
			if r.sensitiveNames[t.Name] == nil {
				r.sensitiveNames[t.Name] = make(map[string]struct{})
			}
			r.sensitiveNames[t.Name][p.Name] = struct{}{}
			if p.Flag != "" {
				if r.sensitiveFlags[t.Name] == nil {
					r.sensitiveFlags[t.Name] = make(map[string]struct{})
				}
				r.sensitiveFlags[t.Name][p.Flag] = struct{}{}
			}
		}
	}
	return r
}

func (r *Redactor) MaskArgs(tool string, args map[string]any) map[string]any {
	if r == nil || len(args) == 0 {
		return args
	}
	names := r.sensitiveNames[tool]
	if len(names) == 0 {
		return args
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if _, ok := names[k]; ok {
			out[k] = Mask
		} else {
			out[k] = v
		}
	}
	return out
}

var fallbackFlags = map[string]struct{}{
	"-p": {}, "-P": {}, "-a": {},
	"--password": {}, "--passwd": {}, "--pass": {},
	"--token": {}, "--api-key": {}, "--apikey": {},
	"--secret": {}, "--access-key": {}, "--secret-key": {}, "--key": {},
}

func (r *Redactor) MaskArgv(tool string, argv []string) []string {
	if len(argv) == 0 {
		return argv
	}
	var toolFlags map[string]struct{}
	if r != nil {
		toolFlags = r.sensitiveFlags[tool]
	}
	out := make([]string, len(argv))
	copy(out, argv)
	for i := 0; i < len(out); i++ {
		tok := out[i]
		if flag, _, combined := strings.Cut(tok, "="); combined {
			if isSensitiveFlag(flag, toolFlags) {
				out[i] = flag + "=" + Mask
			}
			continue
		}
		if isSensitiveFlag(tok, toolFlags) && i+1 < len(out) {
			out[i+1] = Mask
			i++
		}
	}
	return out
}

func isSensitiveFlag(flag string, toolFlags map[string]struct{}) bool {
	if toolFlags != nil {
		if _, ok := toolFlags[flag]; ok {
			return true
		}
	}
	_, ok := fallbackFlags[flag]
	return ok
}

var (
	rePEM      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reJWT      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	reBearer   = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)
	reAWSKey   = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	reKeyValue = regexp.MustCompile(`(?i)\b(password|passwd|pass|token|api[_-]?key|apikey|secret|access[_-]?key|secret[_-]?key)\b(\s*[=:]\s*)(\S+)`)
)

var credentialKeyHints = []string{
	"password", "passwd", "pwd", "secret", "token",
	"apikey", "api_key", "privatekey", "private_key", "credential",
}

func (r *Redactor) MaskCredentialKeys(opts map[string]any) map[string]any {
	if len(opts) == 0 {
		return opts
	}
	var out map[string]any
	for k := range opts {
		if !IsCredentialKey(k) {
			continue
		}
		if out == nil {
			out = make(map[string]any, len(opts))
			for kk, vv := range opts {
				out[kk] = vv
			}
		}
		out[k] = Mask
	}
	if out == nil {
		return opts
	}
	return out
}

func IsCredentialKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	for _, hint := range credentialKeyHints {
		if strings.Contains(k, hint) {
			return true
		}
	}

	return k == "pass" || strings.HasSuffix(k, "pass") || strings.HasSuffix(k, "_pass")
}

func (r *Redactor) MaskText(s string) string {
	if s == "" {
		return s
	}
	s = rePEM.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = reBearer.ReplaceAllString(s, "$1 "+Mask)
	s = reAWSKey.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = reKeyValue.ReplaceAllString(s, "${1}${2}"+Mask)
	return s
}

func (r *Redactor) MaskCredentialsDeep(args map[string]any) map[string]any {
	if len(args) == 0 {
		return args
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if IsCredentialKey(k) {
			out[k] = Mask
			continue
		}
		out[k] = maskValueDeep(v)
	}
	return out
}

func maskValueDeep(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			if IsCredentialKey(k) {
				out[k] = Mask
				continue
			}
			out[k] = maskValueDeep(vv)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, vv := range t {
			out[i] = maskValueDeep(vv)
		}
		return out
	case string:
		return maskJSONString(t)
	default:
		return v
	}
}

func maskJSONString(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "{") {
		return s
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return s
	}
	masked, changed := maskMapTracking(decoded)
	if !changed {
		return s
	}
	buf, err := json.Marshal(masked)
	if err != nil {

		return Mask
	}
	return string(buf)
}

func maskMapTracking(m map[string]any) (map[string]any, bool) {
	out := make(map[string]any, len(m))
	changed := false
	for k, v := range m {
		if IsCredentialKey(k) {
			out[k] = Mask
			changed = true
			continue
		}
		switch t := v.(type) {
		case map[string]any:
			sub, subChanged := maskMapTracking(t)
			out[k] = sub
			changed = changed || subChanged
		case string:
			masked := maskJSONString(t)
			out[k] = masked
			changed = changed || masked != t
		default:
			out[k] = v
		}
	}
	return out, changed
}
