package detrules

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"tester-harness/internal/sigma"
)

// techniqueRE finds ATT&CK technique ids (with an optional sub-technique) in
// free text — Suricata metadata, YARA meta, a KQL/Zeek header comment.
var techniqueRE = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)

func extractTechniques(text string) []string {
	return techniqueRE.FindAllString(text, -1)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// parseSigma parses one Sigma rule document via the harness's own evaluator, so
// evaluability is exactly "the subset we can run".
func parseSigma(body []byte, p string) ([]Rule, []Skipped) {
	r, err := sigma.Parse(body)
	if err != nil {
		return nil, []Skipped{{Path: p, Reason: "sigma: " + err.Error()}}
	}
	known, unknown := splitTechniques(sigma.ParseTags(r.Tags))
	evaluable, note := true, ""
	if serr := sigma.Supported(r); serr != nil {
		evaluable, note = false, serr.Error()
	}
	ls := map[string]string{}
	if v := strings.TrimSpace(r.LogSource.Category); v != "" {
		ls["category"] = v
	}
	if v := strings.TrimSpace(r.LogSource.Product); v != "" {
		ls["product"] = v
	}
	if v := strings.TrimSpace(r.LogSource.Service); v != "" {
		ls["service"] = v
	}
	if len(ls) == 0 {
		ls = nil
	}
	return []Rule{{
		RuleUID:           firstNonEmpty(strings.TrimSpace(r.ID), strings.TrimSpace(r.Title), p),
		Format:            FormatSigma,
		Title:             strings.TrimSpace(r.Title),
		Level:             strings.TrimSpace(r.Level),
		Status:            strings.TrimSpace(r.Status),
		LogSource:         ls,
		Techniques:        known,
		UnknownTechniques: unknown,
		Body:              string(body),
		BodySHA256:        bodyDigest(body),
		Path:              p,
		Evaluable:         evaluable,
		ParseNote:         note,
	}}, nil
}

var suricataAction = regexp.MustCompile(`^(?i)(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass|log|sdrop)\s`)

// parseSuricata reads a .rules file: one rule per non-comment line. The
// technique ids come from the rule's metadata (Suricata's mitre_technique_id).
func parseSuricata(body []byte, p string) ([]Rule, []Skipped) {
	var rules []Rule
	var skipped []Skipped
	for i, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || !suricataAction.MatchString(line) {
			continue
		}
		at := fmt.Sprintf("%s:%d", p, i+1)
		sid := suricataOption(line, "sid")
		if sid == "" {
			skipped = append(skipped, Skipped{Path: at, Reason: "suricata: rule has no sid"})
			continue
		}
		known, unknown := splitTechniques(extractTechniques(suricataOption(line, "metadata")))
		note := strings.TrimSpace(strings.Join(nonEmptyPairs(
			"classtype", suricataOption(line, "classtype"),
			"rev", suricataOption(line, "rev"),
		), " "))
		rules = append(rules, Rule{
			RuleUID:           sid,
			Format:            FormatSuricata,
			Title:             suricataOption(line, "msg"),
			Techniques:        known,
			UnknownTechniques: unknown,
			Body:              line,
			BodySHA256:        bodyDigest([]byte(line)),
			Path:              p,
			Evaluable:         false,
			ParseNote:         note,
		})
	}
	if len(rules) == 0 && len(skipped) == 0 {
		skipped = append(skipped, Skipped{Path: p, Reason: "suricata: no rule found"})
	}
	return rules, skipped
}

// suricataOption returns a rule option's value: msg and classtype are quoted or
// bare, metadata is the comma list, each terminated by ';'.
func suricataOption(line, key string) string {
	re := regexp.MustCompile(`(?i)(?:^|[(;])\s*` + regexp.QuoteMeta(key) + `\s*:\s*([^;]*);`)
	m := re.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return strings.Trim(strings.TrimSpace(m[1]), `"`)
}

func nonEmptyPairs(pairs ...string) []string {
	var out []string
	for i := 0; i+1 < len(pairs); i += 2 {
		if v := strings.TrimSpace(pairs[i+1]); v != "" {
			out = append(out, pairs[i]+"="+v)
		}
	}
	return out
}

var yaraRuleStart = regexp.MustCompile(`(?m)^\s*(?:global\s+|private\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)`)

// parseYARA reads a .yar file, which may hold several rule blocks. Technique ids
// come from each rule's meta block and its tag list.
func parseYARA(body []byte, p string) ([]Rule, []Skipped) {
	text := string(body)
	var rules []Rule
	var skipped []Skipped
	for _, loc := range yaraRuleStart.FindAllStringSubmatchIndex(text, -1) {
		name := text[loc[2]:loc[3]]
		rel := strings.IndexByte(text[loc[1]:], '{')
		if rel < 0 {
			skipped = append(skipped, Skipped{Path: p + ":" + name, Reason: "yara: rule has no body"})
			continue
		}
		open := loc[1] + rel
		end := matchBrace(text, open)
		if end < 0 {
			skipped = append(skipped, Skipped{Path: p + ":" + name, Reason: "yara: unbalanced braces"})
			continue
		}
		block := text[loc[0] : end+1]
		header := text[loc[1]:open] // between the name and the body: ": tag1 tag2"
		meta := yaraSection(block, "meta")
		known, unknown := splitTechniques(extractTechniques(meta + " " + header))
		title := firstNonEmpty(yaraMetaValue(meta, "description"), name)
		rules = append(rules, Rule{
			RuleUID:           name,
			Format:            FormatYARA,
			Title:             title,
			Techniques:        known,
			UnknownTechniques: unknown,
			Body:              block,
			BodySHA256:        bodyDigest([]byte(block)),
			Path:              p,
			Evaluable:         false,
		})
	}
	if len(rules) == 0 && len(skipped) == 0 {
		skipped = append(skipped, Skipped{Path: p, Reason: "yara: no rule found"})
	}
	return rules, skipped
}

// matchBrace returns the index of the '}' matching the '{' at open, or -1.
func matchBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

var yaraSectionKeywords = []string{"meta:", "strings:", "condition:"}

// yaraSection returns the text of a rule block's named section (e.g. "meta"),
// from its keyword to the next section keyword or the block's end.
func yaraSection(block, name string) string {
	lower := strings.ToLower(block)
	start := strings.Index(lower, name+":")
	if start < 0 {
		return ""
	}
	rest := block[start+len(name)+1:]
	restLower := lower[start+len(name)+1:]
	cut := len(rest)
	for _, kw := range yaraSectionKeywords {
		if kw == name+":" {
			continue
		}
		if idx := strings.Index(restLower, kw); idx >= 0 && idx < cut {
			cut = idx
		}
	}
	return rest[:cut]
}

func yaraMetaValue(meta, key string) string {
	re := regexp.MustCompile(fmt.Sprintf(`(?i)\b%s\s*=\s*"([^"]*)"`, regexp.QuoteMeta(key)))
	m := re.FindStringSubmatch(meta)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// parseHeader reads a KQL or Zeek file: the whole file is one rule, and its
// technique ids and title come from the leading comment header.
func parseHeader(format string, body []byte, p string) ([]Rule, []Skipped) {
	text := string(body)
	prefix := "//"
	if format == FormatZeek {
		prefix = "#"
	}
	var header strings.Builder
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, prefix) {
			break // the header ends at the first non-comment line
		}
		header.WriteString(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
		header.WriteByte('\n')
	}
	known, unknown := splitTechniques(extractTechniques(header.String()))
	title := firstNonEmpty(firstLine(header.String()), path.Base(p))
	return []Rule{{
		RuleUID:           p,
		Format:            format,
		Title:             title,
		Techniques:        known,
		UnknownTechniques: unknown,
		Body:              text,
		BodySHA256:        bodyDigest(body),
		Path:              p,
		Evaluable:         false,
	}}, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}
