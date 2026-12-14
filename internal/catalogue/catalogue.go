// Package catalogue models an exploit-module catalogue and selects from it.
// Entry is the normalized module record; Rank scores entries against Criteria
// (CVE, ATT&CK technique, port, product, platform, credential posture) to
// recommend candidates. A SandboxSource loads and version-stamps entries by
// reading the Metasploit module metadata from inside a sandbox.
package catalogue

import (
	"strings"
	"time"
)

const SourceMetasploit = "metasploit"

// SourceOperatorPoC is the catalogue source of operator-authored, signed
// proof-of-concept artifacts. A "poc:<id>" technique resolves to an approved
// (non-superseded) artifact through the same gate as any other exploit.
const SourceOperatorPoC = "poc"

const (
	RankManual    = 0
	RankLow       = 100
	RankAverage   = 200
	RankNormal    = 300
	RankGood      = 400
	RankGreat     = 500
	RankExcellent = 600
)

func RankName(rank int) string {
	switch rank {
	case RankExcellent:
		return "Excellent"
	case RankGreat:
		return "Great"
	case RankGood:
		return "Good"
	case RankNormal:
		return "Normal"
	case RankAverage:
		return "Average"
	case RankLow:
		return "Low"
	case RankManual:
		return "Manual"
	default:
		return "Unknown"
	}
}

type Entry struct {
	Catalogue        string
	CatalogueVersion string

	Module      string
	Name        string
	Description string

	DisclosureDate *time.Time
	Rank           int
	Platform       string
	Arch           string

	SupportsCheck bool

	PostAuth bool

	CVEs              []string
	ATTCKTechniqueIDs []string
	EDBIDs            []string
	Ports             []int

	SessionTypes []string
}

func (e Entry) HasCVE(cve string) bool {
	want := strings.ToUpper(strings.TrimSpace(cve))
	for _, c := range e.CVEs {
		if strings.ToUpper(c) == want {
			return true
		}
	}
	return false
}
