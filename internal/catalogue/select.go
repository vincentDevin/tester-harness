package catalogue

import (
	"fmt"
	"sort"
	"strings"
)

type Criteria struct {
	CVEs []string

	ATTCKTechniqueIDs []string

	Ports []int

	Platform string

	Product string

	HaveCredentials bool

	Limit int
}

const DefaultLimit = 10

func (c Criteria) IsEmpty() bool {
	return len(c.CVEs) == 0 && len(c.ATTCKTechniqueIDs) == 0 && len(c.Ports) == 0 &&
		strings.TrimSpace(c.Platform) == "" && strings.TrimSpace(c.Product) == ""
}

const (
	weightCVE     = 1000
	weightATTCK   = 120
	weightPort    = 60
	weightProduct = 30

	weightSupportsCheck = 15

	penaltyPostAuthNoCreds = -800
)

type Candidate struct {
	Entry

	Score int

	Reasons []string
}

func Rank(entries []Entry, c Criteria) []Candidate {
	if len(entries) == 0 || c.IsEmpty() {
		return nil
	}

	wantCVE := upperSet(c.CVEs)
	wantATTCK := upperSet(c.ATTCKTechniqueIDs)
	wantPorts := intSet(c.Ports)
	platform := strings.ToLower(strings.TrimSpace(c.Platform))
	product := strings.ToLower(strings.TrimSpace(c.Product))

	out := make([]Candidate, 0, len(entries))
	for _, e := range entries {
		var score int
		var reasons []string

		var matchedCVEs []string
		for _, cve := range e.CVEs {
			if _, ok := wantCVE[strings.ToUpper(cve)]; ok {
				matchedCVEs = append(matchedCVEs, cve)
			}
		}
		if len(matchedCVEs) > 0 {

			score += weightCVE
			reasons = append(reasons, "matches "+strings.Join(matchedCVEs, ", "))
		}

		if len(matchedCVEs) == 0 && len(wantATTCK) > 0 {
			var matchedATTCK []string
			for _, id := range e.ATTCKTechniqueIDs {
				if _, ok := wantATTCK[strings.ToUpper(id)]; ok {
					matchedATTCK = append(matchedATTCK, id)
				}
			}
			if len(matchedATTCK) > 0 {
				score += weightATTCK
				reasons = append(reasons, "same ATT&CK technique ("+strings.Join(matchedATTCK, ", ")+")")
			}
		}

		var matchedPorts []int
		for _, p := range e.Ports {
			if _, ok := wantPorts[p]; ok {
				matchedPorts = append(matchedPorts, p)
			}
		}
		if len(matchedPorts) > 0 {
			score += weightPort
			reasons = append(reasons, fmt.Sprintf("targets observed port %s", joinInts(matchedPorts)))
		}

		if product != "" && matchesProduct(e, product) {
			score += weightProduct
			reasons = append(reasons, "module path or name mentions "+c.Product)
		}

		if score == 0 {
			continue
		}

		if platform != "" && e.Platform != "" &&
			!strings.Contains(strings.ToLower(e.Platform), platform) {
			continue
		}

		if e.SupportsCheck {
			score += weightSupportsCheck
			reasons = append(reasons, "supports a non-exploitative check")
		}
		if e.PostAuth && !c.HaveCredentials {
			score += penaltyPostAuthNoCreds
			reasons = append(reasons, "NEEDS CREDENTIALS, which this engagement does not hold")
		}

		reasons = append(reasons, fmt.Sprintf("reliability rank %s (%d)", RankName(e.Rank), e.Rank))
		out = append(out, Candidate{Entry: e, Score: score, Reasons: reasons})
	}

	if len(out) == 0 {

		return nil
	}

	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })

	limit := c.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func less(a, b Candidate) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}

	if a.Rank != b.Rank {
		return a.Rank > b.Rank
	}

	if a.SupportsCheck != b.SupportsCheck {
		return a.SupportsCheck
	}

	switch {
	case a.DisclosureDate != nil && b.DisclosureDate != nil:
		if !a.DisclosureDate.Equal(*b.DisclosureDate) {
			return a.DisclosureDate.After(*b.DisclosureDate)
		}
	case a.DisclosureDate != nil:
		return true
	case b.DisclosureDate != nil:
		return false
	}
	return a.Module < b.Module
}

func matchesProduct(e Entry, product string) bool {
	hay := strings.ToLower(e.Module + " " + e.Name)
	for f := range strings.FieldsSeq(product) {
		if !strings.Contains(hay, f) {
			return false
		}
	}
	return true
}

func upperSet(in []string) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for _, s := range in {
		if v := strings.ToUpper(strings.TrimSpace(s)); v != "" {
			out[v] = struct{}{}
		}
	}
	return out
}

func intSet(in []int) map[int]struct{} {
	out := make(map[int]struct{}, len(in))
	for _, v := range in {
		out[v] = struct{}{}
	}
	return out
}

func joinInts(in []int) string {
	parts := make([]string, 0, len(in))
	for _, v := range in {
		parts = append(parts, fmt.Sprint(v))
	}
	return strings.Join(parts, ", ")
}
