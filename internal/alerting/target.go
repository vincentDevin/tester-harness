package alerting

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Formats an alert target may request. The dispatcher implements exactly
// these; alert_webhooks.format is CHECK-constrained to the same list.
const (
	FormatGeneric  = "generic"
	FormatDiscord  = "discord"
	FormatCEFName  = "cef"
	FormatSlack    = "slack"
	FormatTelegram = "telegram"
)

// Formats lists every format the dispatcher implements, in display order.
// Every surface that offers a format (REST, the MCP tool, the console) offers
// this list and nothing else.
var Formats = []string{FormatGeneric, FormatDiscord, FormatCEFName, FormatSlack, FormatTelegram}

// AgentFormats are the formats an agent may propose a target in: those that
// need no options. A Telegram target names its recipient in its options, so
// only an operator creates one.
var AgentFormats = []string{FormatGeneric, FormatDiscord, FormatCEFName, FormatSlack}

// chatFormats are delivered to a chat service's https API, never to a syslog
// collector.
var chatFormats = map[string]bool{FormatDiscord: true, FormatSlack: true, FormatTelegram: true}

// Options a target may carry.
const (
	// OptionMinPriority is the lowest priority decision a finding_priority
	// alert is sent for: act, attend or track. Unset means act.
	OptionMinPriority = "min_priority"
	// OptionChatID is the Telegram chat a telegram target posts to.
	OptionChatID = "chat_id"
)

// priorityRank orders priority outcomes; an unknown one ranks 0.
var priorityRank = map[string]int{"track": 1, "attend": 2, "act": 3}

// URLSchemes lists the URL schemes a target may use. The scheme picks the
// transport: HTTP POST, syslog over UDP, TCP or TLS, or email over TLS.
var URLSchemes = []string{"https", "http", "syslog", "syslog+udp", "syslog+tcp", "syslog+tls", "smtps", "smtp"}

// NormalizeFormat returns the stored form of a requested format. An empty
// value and the legacy "json" mean generic, which is what they were always
// delivered as.
func NormalizeFormat(format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "", "json":
		return FormatGeneric, nil
	case "syslog":
		return "", fmt.Errorf("syslog is a transport, not a format: use a syslog:// URL with format %s or %s", FormatGeneric, FormatCEFName)
	}
	for _, known := range Formats {
		if f == known {
			return f, nil
		}
	}
	return "", fmt.Errorf("unsupported format %q: use %s", format, strings.Join(Formats, ", "))
}

// ValidateTarget checks a target before it is stored and returns its format
// in stored form. Every surface that writes a target calls it.
func ValidateTarget(rawURL, format string) (string, error) {
	if err := ValidateTargetURL(rawURL); err != nil {
		return "", err
	}
	f, err := NormalizeFormat(format)
	if err != nil {
		return "", err
	}
	switch {
	case isSMTPURL(rawURL) && f != FormatGeneric:
		return "", fmt.Errorf("an email target's format is %s: the alert is sent as a plain-text message", FormatGeneric)
	case chatFormats[f] && (isSyslogURL(rawURL) || isSMTPURL(rawURL)):
		return "", fmt.Errorf("format %s needs the chat service's https URL, not a syslog collector", f)
	}
	return f, nil
}

// ValidateOptions checks a target's options for its transport and format and
// returns them in stored form: min_priority for any target, the chat_id a
// telegram target needs, and an email target's recipients and sender. Every
// surface that writes options calls it.
func ValidateOptions(rawURL, format string, opts map[string]any) (map[string]any, error) {
	if p, ok := opts[OptionMinPriority].(string); ok || opts[OptionMinPriority] != nil {
		if p = strings.ToLower(strings.TrimSpace(p)); priorityRank[p] == 0 {
			return nil, fmt.Errorf("%s must be act, attend or track", OptionMinPriority)
		}
		opts = maps.Clone(opts)
		opts[OptionMinPriority] = p
	}
	if v, ok := opts[OptionTLSCA]; ok {
		bundle, err := validateCA(rawURL, v)
		if err != nil {
			return nil, err
		}
		opts = maps.Clone(opts)
		opts[OptionTLSCA] = bundle
	}
	if isSMTPURL(rawURL) {
		return emailOptions(opts)
	}
	out := map[string]any{}
	for k, v := range opts {
		switch k {
		case OptionMinPriority, OptionTLSCA:
			out[k] = v
		case OptionChatID:
			id := chatID(v)
			if format != FormatTelegram || id == "" {
				return nil, fmt.Errorf("%s is a telegram target's chat, and cannot be empty", OptionChatID)
			}
			out[k] = id
		default:
			return nil, fmt.Errorf("unknown option %q: a target takes %s and %s, and a telegram target %s", k, OptionMinPriority, OptionTLSCA, OptionChatID)
		}
	}
	if _, ok := out[OptionChatID]; format == FormatTelegram && !ok {
		return nil, fmt.Errorf("a telegram target needs the %s it posts to", OptionChatID)
	}
	return out, nil
}

// AgentMayPropose reports why an agent may not propose a target at rawURL in
// format, or "" when it may. Telegram and email targets name their recipients
// in options only an operator sets: an agent that chose them would have an
// exfiltration channel one approval away.
func AgentMayPropose(rawURL, format string) string {
	const why = " target names its recipients in options only an operator sets: add it from the console or the REST API"
	if isSMTPURL(rawURL) {
		return "an email" + why
	}
	if !slices.Contains(AgentFormats, format) {
		return "a " + format + why
	}
	return ""
}

// MaskURL keeps only scheme and host. For chat webhooks the path and query
// are the credential, and userinfo is dropped with them.
func MaskURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted]"
	}
	out := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		out += "/…"
	}
	return out
}

// URLDigest is the hex SHA-256 of a target URL as stored. It names a
// destination in records that must not hold the URL itself.
func URLDigest(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// chatID is a chat id as given: a string, or a number JSON decoded (a
// Telegram group's id is a large negative integer).
func chatID(v any) string {
	switch id := v.(type) {
	case string:
		return strings.TrimSpace(id)
	case float64:
		return strconv.FormatFloat(id, 'f', -1, 64)
	case json.Number:
		return id.String()
	}
	return ""
}
