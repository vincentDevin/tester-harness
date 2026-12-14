package priority

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"tester-harness/internal/assets"
	"tester-harness/internal/cvss"
	"tester-harness/internal/proof"
)

// Signals is what is known about a finding when its inputs are read.
type Signals struct {
	// CVSSVector and CVSSScore are as stored on the finding; either may be
	// absent.
	CVSSVector string
	CVSSScore  *float64
	// Proofs are the finding's exploit attempts that succeeded.
	Proofs []Proof
	// PoCModules are exploit-catalogue modules that name one of the
	// finding's CVEs.
	PoCModules []string
	// Asset is the operator-declared class the finding's asset resolved to.
	Asset assets.Resolution
	// KnownExploited are the finding's CVEs a known-exploited catalogue
	// lists: exploited in the wild.
	KnownExploited []KnownExploited
	// EPSS are the finding's CVEs' exploit prediction scores.
	EPSS []EPSPScore
	// KEVAsOf and EPSSAsOf are the dates of the snapshots in force.
	KEVAsOf  string
	EPSSAsOf string
}

// KnownExploited is a CVE a known-exploited catalogue lists, and since when.
type KnownExploited struct {
	CVE   string `json:"cve"`
	Added string `json:"added,omitempty"`
	AsOf  string `json:"as_of,omitempty"` // YYYY-MM-DD of the catalogue in force
}

// EPSPScore is a CVE's exploit prediction score and its percentile.
type EPSPScore struct {
	CVE        string  `json:"cve"`
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	AsOf       string  `json:"as_of,omitempty"`
}

// Provenance is the exploitation snapshot a decision consulted: the KEV rows
// that matched, the highest EPSS reading, and the dates of the catalogues in
// force.
type Provenance struct {
	KEV      []KnownExploited `json:"kev,omitempty"`
	EPSS     *EPSPScore       `json:"epss,omitempty"` // the highest-scoring CVE, whether or not it promoted
	KEVAsOf  string           `json:"kev_as_of,omitempty"`
	EPSSAsOf string           `json:"epss_as_of,omitempty"`
}

// Proof is a succeeded exploit attempt and the success predicate that held.
type Proof struct {
	AttemptID int64
	// Predicate is the attempt's predicate kind, empty if it was not recorded.
	Predicate proof.Kind
}

// Assessment is the inputs read from a finding's signals and the basis of
// each.
type Assessment struct {
	Inputs Inputs `json:"inputs"`
	Basis  Basis  `json:"basis"`
	// Score says whether the finding's CVSS score agrees with its vector. The
	// score never feeds Inputs: impact and automatable are read from the
	// vector's metrics.
	Score      ScoreCheck `json:"score_check"`
	Provenance Provenance `json:"provenance"`
}

// Basis says what each input was read from, or why it is Unknown.
type Basis struct {
	Exploitation string `json:"exploitation"`
	Automatable  string `json:"automatable"`
	Impact       string `json:"impact"`
	Asset        string `json:"asset"`
}

// ScoreStatus is the result of checking a finding's CVSS score.
type ScoreStatus string

// Score statuses.
const (
	ScoreNotGiven     ScoreStatus = "not_given"    // the finding has no score
	ScoreConsistent   ScoreStatus = "consistent"   // the score is its vector's base score
	ScoreInconsistent ScoreStatus = "inconsistent" // the vector's base score is different
	ScoreUnverified   ScoreStatus = "unverified"   // the score cannot be checked
)

// ScoreCheck is a ScoreStatus and the reason for it.
type ScoreCheck struct {
	Status ScoreStatus `json:"status"`
	Reason string      `json:"reason"`
}

// Assess reads a finding's inputs from its signals against the built-in
// policy. Exploitation is active when a known-exploited catalogue lists one of
// its CVEs, proven when a succeeded attempt held a strong predicate, and poc
// when one held a weaker one, the exploit catalogue has a module for the
// finding's CVE, or EPSS is at or above the policy's threshold.
// Impact is total when an attempt opened a session or the CVSS vector rates
// confidentiality, integrity and availability all high. Automatable follows
// the vector. Asset is the operator-declared class of the affected asset,
// Unknown when none matches: the harness never guesses what an asset is
// worth. Anything that cannot be read is Unknown, and its basis says why.
func Assess(s Signals) Assessment { return AssessWith(s, Default()) }

// AssessWith reads a finding's inputs from its signals against p. A nil p
// uses the built-in policy. The signals and their basis are those of Assess.
func AssessWith(s Signals, p *Policy) Assessment {
	if p == nil {
		p = Default()
	}
	pol := p.Exploitation()

	proofs := slices.Clone(s.Proofs)
	slices.SortFunc(proofs, func(a, b Proof) int { return cmp.Compare(a.AttemptID, b.AttemptID) })

	var vec cvss.Vector
	var vecErr error
	if strings.TrimSpace(s.CVSSVector) != "" {
		vec, vecErr = cvss.Parse(s.CVSSVector)
	}
	v := vector{given: strings.TrimSpace(s.CVSSVector) != "", parsed: vec, err: vecErr}

	var a Assessment
	a.Inputs.Exploitation, a.Basis.Exploitation = exploitation(s, proofs, pol)
	a.Inputs.Impact, a.Basis.Impact = impact(proofs, v)
	a.Inputs.Automatable, a.Basis.Automatable = automatable(v)
	a.Inputs.Asset, a.Basis.Asset = asset(s.Asset)
	a.Score = checkScore(s.CVSSScore, v)
	a.Provenance = provenance(s)
	return a
}

// criticalities maps an operator-declared criticality to the asset value.
var criticalities = map[assets.Criticality]Asset{
	assets.CrownJewel: AssetCritical, assets.High: AssetHigh, assets.Normal: AssetNormal, assets.Low: AssetLow,
}

func asset(r assets.Resolution) (Asset, string) {
	v, ok := criticalities[r.Class.Criticality]
	if !r.Known || !ok {
		return Unknown, "unclassified: no operator-declared asset class matches"
	}
	return v, fmt.Sprintf("operator-declared %s (%s)", r.Class.Criticality, r.MatchedBy)
}

// vector is a finding's CVSS vector as read: absent, unreadable or parsed.
type vector struct {
	given  bool
	parsed cvss.Vector
	err    error
}

// unreadable returns the basis of an input that needs a vector it does not
// have, or "" when the vector was read.
func (v vector) unreadable() string {
	switch {
	case !v.given:
		return "no CVSS vector"
	case v.err != nil:
		return "CVSS vector not readable: " + v.err.Error()
	}
	return ""
}

func exploitation(s Signals, proofs []Proof, p ExploitationPolicy) (Exploitation, string) {
	// Exploitation in the wild outranks a proof of our own.
	if len(s.KnownExploited) > 0 {
		k := slices.MinFunc(s.KnownExploited, func(a, b KnownExploited) int { return cmp.Compare(a.CVE, b.CVE) })
		return ExploitationActive, kevBasis(k)
	}
	if len(proofs) > 0 {
		best := proofs[0]
		for _, p := range proofs[1:] {
			if strength(p.Predicate) > strength(best.Predicate) {
				best = p
			}
		}
		switch best.Predicate.Strength() {
		case proof.StrengthStrong:
			return ExploitationProven, fmt.Sprintf("attempt #%d held its %s predicate (strong proof)", best.AttemptID, best.Predicate)
		case proof.StrengthModerate:
			return ExploitationPoC, fmt.Sprintf("attempt #%d held its %s predicate (moderate proof)", best.AttemptID, best.Predicate)
		}
		if best.Predicate == proof.KindNone {
			return ExploitationPoC, fmt.Sprintf("attempt #%d succeeded but its predicate was not recorded", best.AttemptID)
		}
		return ExploitationPoC, fmt.Sprintf("attempt #%d succeeded but its predicate %q is not a known kind", best.AttemptID, best.Predicate)
	}
	if mods := sortedUnique(s.PoCModules); len(mods) > 0 {
		return ExploitationPoC, "the exploit catalogue has a module for its CVE: " + summarize(mods)
	}
	// EPSS never overrides a proof, a catalogue module or a KEV row.
	if ranked := rankedEPSS(s.EPSS); len(ranked) > 0 {
		for _, e := range ranked {
			if p.EPSSPromotes(e.Score, e.Percentile) {
				return ExploitationPoC, epssBasis(e, p, true)
			}
		}
		return ExploitationNone, epssBasis(ranked[0], p, false)
	}
	return Unknown, "no succeeded exploit attempt, no catalogue module for its CVEs and no known-exploited data"
}

func kevBasis(k KnownExploited) string {
	basis := k.CVE + " is listed as known exploited"
	var parts []string
	if k.Added != "" {
		parts = append(parts, "added "+k.Added)
	}
	if k.AsOf != "" {
		parts = append(parts, "catalogue as of "+k.AsOf)
	}
	if len(parts) > 0 {
		basis += " (" + strings.Join(parts, ", ") + ")"
	}
	return basis
}

func epssBasis(e EPSPScore, p ExploitationPolicy, promotes bool) string {
	basis := fmt.Sprintf("%s EPSS %.2f (percentile %.2f", e.CVE, e.Score, e.Percentile)
	if e.AsOf != "" {
		basis += ", as of " + e.AsOf
	}
	basis += ")"
	if promotes {
		return basis + fmt.Sprintf(" is at or above the policy threshold (score %.2f or percentile %.2f)", p.EPSSScore, p.EPSSPercentile)
	}
	return basis + " is below the policy threshold"
}

// rankedEPSS returns the scores highest first, by score, then percentile,
// then CVE, so the same input always names the same CVE.
func rankedEPSS(scores []EPSPScore) []EPSPScore {
	out := make([]EPSPScore, 0, len(scores))
	for _, e := range scores {
		if strings.TrimSpace(e.CVE) != "" {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b EPSPScore) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Percentile, a.Percentile); c != 0 {
			return c
		}
		return cmp.Compare(a.CVE, b.CVE)
	})
	return out
}

func provenance(s Signals) Provenance {
	pv := Provenance{KEVAsOf: s.KEVAsOf, EPSSAsOf: s.EPSSAsOf}
	if len(s.KnownExploited) > 0 {
		pv.KEV = slices.Clone(s.KnownExploited)
	}
	if ranked := rankedEPSS(s.EPSS); len(ranked) > 0 {
		best := ranked[0]
		pv.EPSS = &best
	}
	return pv
}

// Signature is a hex SHA-256 over the provenance's canonical rendering: KEV
// rows sorted by CVE, added date and snapshot, then the EPSS score, then the
// snapshot dates. It is stable across processes and restarts, and an empty
// provenance has a stable signature of its own, so a decision made before any
// snapshot was consulted is still reproducible.
func (pv Provenance) Signature() string {
	h := sha256.New()
	kev := slices.Clone(pv.KEV)
	slices.SortFunc(kev, func(a, b KnownExploited) int {
		if c := cmp.Compare(a.CVE, b.CVE); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Added, b.Added); c != 0 {
			return c
		}
		return cmp.Compare(a.AsOf, b.AsOf)
	})
	for _, k := range kev {
		fmt.Fprintf(h, "kev %s %s %s\n", k.CVE, k.Added, k.AsOf)
	}
	if pv.EPSS != nil {
		fmt.Fprintf(h, "epss %s %g %g %s\n", pv.EPSS.CVE, pv.EPSS.Score, pv.EPSS.Percentile, pv.EPSS.AsOf)
	}
	fmt.Fprintf(h, "kev_as_of %s\nepss_as_of %s\n", pv.KEVAsOf, pv.EPSSAsOf)
	return hex.EncodeToString(h.Sum(nil))
}

// Staleness says whether the snapshots a decision consulted are older than
// the policy allows, and how old each is in whole days.
type Staleness struct {
	KEV         bool `json:"kev"`
	EPSS        bool `json:"epss"`
	KEVAgeDays  int  `json:"kev_age_days"`
	EPSSAgeDays int  `json:"epss_age_days"`
}

// Stale reports each snapshot's age in whole days from its as-of date to now
// (UTC, date-truncated). A missing or unparseable date reports not stale and
// age 0; a future date reports age 0.
func (pv Provenance) Stale(now time.Time, p ExploitationPolicy) Staleness {
	kevAge, kevStale := staleDays(pv.KEVAsOf, now, p.KEVMaxAgeDays)
	epssAge, epssStale := staleDays(pv.EPSSAsOf, now, p.EPSSMaxAgeDays)
	return Staleness{KEV: kevStale, EPSS: epssStale, KEVAgeDays: kevAge, EPSSAgeDays: epssAge}
}

func staleDays(asOf string, now time.Time, maxAgeDays int) (int, bool) {
	t, err := time.Parse(time.DateOnly, asOf)
	if err != nil {
		return 0, false
	}
	y, m, d := now.UTC().Date()
	age := int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Sub(t).Hours() / 24)
	if age < 0 {
		age = 0
	}
	return age, age > maxAgeDays
}

func strength(k proof.Kind) int {
	switch k.Strength() {
	case proof.StrengthStrong:
		return 2
	case proof.StrengthModerate:
		return 1
	}
	return 0
}

func impact(proofs []Proof, v vector) (Impact, string) {
	for _, p := range proofs {
		if p.Predicate == proof.KindSessionOpened {
			return ImpactTotal, fmt.Sprintf("attempt #%d opened a session on the target", p.AttemptID)
		}
	}
	if why := v.unreadable(); why != "" {
		return Unknown, why
	}
	names := [3]string{"C", "I", "A"}
	if v.parsed.Version() == cvss.V40 {
		names = [3]string{"VC", "VI", "VA"}
	}
	var metrics []string
	allHigh := true
	for _, n := range names {
		val := v.parsed.Metric(n)
		metrics = append(metrics, n+":"+val)
		allHigh = allHigh && val == "H"
	}
	if allHigh {
		return ImpactTotal, "CVSS " + strings.Join(metrics, "/")
	}
	return ImpactPartial, "CVSS " + strings.Join(metrics, "/") + " (total needs all three high)"
}

func automatable(v vector) (Automatable, string) {
	if why := v.unreadable(); why != "" {
		return Unknown, why
	}
	need := []string{"AV:N", "AC:L", "PR:N", "UI:N"}
	if v.parsed.Version() == cvss.V40 {
		switch v.parsed.Metric("AU") {
		case "Y":
			return AutomatableYes, "CVSS AU:Y"
		case "N":
			return AutomatableNo, "CVSS AU:N"
		}
		need = []string{"AV:N", "AC:L", "AT:N", "PR:N", "UI:N"}
	}
	var against []string
	for _, m := range need {
		name, want, _ := strings.Cut(m, ":")
		if got := v.parsed.Metric(name); got != want {
			against = append(against, name+":"+got)
		}
	}
	if len(against) == 0 {
		return AutomatableYes, "CVSS " + strings.Join(need, "/")
	}
	return AutomatableNo, "CVSS " + strings.Join(against, "/") + " (automatable needs " + strings.Join(need, "/") + ")"
}

func checkScore(score *float64, v vector) ScoreCheck {
	if score == nil {
		return ScoreCheck{Status: ScoreNotGiven, Reason: "no CVSS score"}
	}
	if why := v.unreadable(); why != "" {
		return ScoreCheck{Status: ScoreUnverified, Reason: why}
	}
	c := v.parsed.CheckScore(*score)
	switch {
	case c.Consistent:
		return ScoreCheck{Status: ScoreConsistent, Reason: fmt.Sprintf("%.1f is the vector's base score", c.Computed)}
	case c.Verified:
		return ScoreCheck{Status: ScoreInconsistent, Reason: c.Reason}
	}
	return ScoreCheck{Status: ScoreUnverified, Reason: c.Reason}
}

func sortedUnique(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
