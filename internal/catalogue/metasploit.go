package catalogue

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const MetasploitMetadataPath = "/usr/share/metasploit-framework/db/modules_metadata_base.json"

type msfEntry struct {
	Type            string       `json:"type"`
	FullName        string       `json:"fullname"`
	Name            string       `json:"name"`
	Description     string       `json:"description"`
	DisclosureDate  string       `json:"disclosure_date"`
	Rank            int          `json:"rank"`
	Platform        string       `json:"platform"`
	Arch            string       `json:"arch"`
	Check           bool         `json:"check"`
	PostAuth        bool         `json:"post_auth"`
	References      []string     `json:"references"`
	AutofilterPorts []int        `json:"autofilter_ports"`
	SessionTypes    sessionTypes `json:"session_types"`
}

type sessionTypes []string

func (s *sessionTypes) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "null" || trimmed == "false" || trimmed == "true" {
		*s = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {

		*s = nil
		return nil
	}
	*s = list
	return nil
}

func ParseMetasploit(r io.Reader, version string) ([]Entry, error) {
	if strings.TrimSpace(version) == "" {
		return nil, fmt.Errorf("catalogue: a catalogue version is required — an entry whose provenance is unknown cannot support a retest")
	}

	var raw map[string]msfEntry
	dec := json.NewDecoder(r)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("catalogue: parse metasploit metadata: %w", err)
	}
	if len(raw) == 0 {

		return nil, fmt.Errorf("catalogue: metasploit metadata contained no modules — wrong file?")
	}

	out := make([]Entry, 0, len(raw)/2)
	for key, m := range raw {
		if !strings.EqualFold(m.Type, "exploit") {
			continue
		}
		module := strings.TrimSpace(m.FullName)
		if module == "" {

			module = strings.TrimSpace(key)
		}
		if module == "" {
			continue
		}

		e := Entry{
			Catalogue:        SourceMetasploit,
			CatalogueVersion: version,
			Module:           module,
			Name:             strings.TrimSpace(m.Name),
			Description:      strings.TrimSpace(m.Description),
			Rank:             m.Rank,
			Platform:         strings.TrimSpace(m.Platform),
			Arch:             strings.TrimSpace(m.Arch),
			SupportsCheck:    m.Check,
			PostAuth:         m.PostAuth,
			Ports:            dedupeInts(m.AutofilterPorts),
			SessionTypes:     dedupeStrings(m.SessionTypes),
		}
		if d, ok := parseDisclosureDate(m.DisclosureDate); ok {
			e.DisclosureDate = &d
		}
		e.CVEs, e.ATTCKTechniqueIDs, e.EDBIDs = splitReferences(m.References)
		out = append(out, e)
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("catalogue: metasploit metadata contained no exploit modules")
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Module < out[j].Module })
	return out, nil
}

func splitReferences(refs []string) (cves, attck, edb []string) {
	seenCVE := map[string]struct{}{}
	seenATT := map[string]struct{}{}
	seenEDB := map[string]struct{}{}

	for _, ref := range refs {
		r := strings.TrimSpace(ref)
		switch {
		case strings.HasPrefix(strings.ToUpper(r), "CVE-"):
			v := strings.ToUpper(r)
			if _, dup := seenCVE[v]; !dup {
				seenCVE[v] = struct{}{}
				cves = append(cves, v)
			}
		case strings.HasPrefix(r, "ATT&CK-"):

			v := strings.TrimPrefix(r, "ATT&CK-")
			if v != "" {
				if _, dup := seenATT[v]; !dup {
					seenATT[v] = struct{}{}
					attck = append(attck, v)
				}
			}
		case strings.HasPrefix(strings.ToUpper(r), "EDB-"):
			v := strings.TrimPrefix(strings.ToUpper(r), "EDB-")
			if v != "" {
				if _, dup := seenEDB[v]; !dup {
					seenEDB[v] = struct{}{}
					edb = append(edb, v)
				}
			}
		}
	}

	sort.Strings(cves)
	sort.Strings(attck)
	sort.Strings(edb)
	return cves, attck, edb
}

func parseDisclosureDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{"2006-01-02", time.RFC3339, "2006-01-02 15:04:05 -0700"} {
		if d, err := time.Parse(layout, s); err == nil {
			return d.UTC(), true
		}
	}
	return time.Time{}, false
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func dedupeInts(in []int) []int {
	if len(in) == 0 {
		return []int{}
	}
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if v <= 0 || v > 65535 {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

func FormatVersion(frameworkVersion, imageRef string) string {
	fv := strings.TrimSpace(frameworkVersion)
	ir := strings.TrimSpace(imageRef)
	switch {
	case fv != "" && ir != "":
		return fv + "@" + ir
	case fv != "":
		return fv
	default:
		return ir
	}
}
