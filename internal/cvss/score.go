package cvss

import (
	"fmt"
	"math"
)

// v3 base metric weights.
var (
	attackVector     = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	attackComplexity = map[string]float64{"L": 0.77, "H": 0.44}
	privileges       = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	privilegesScoped = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5} // scope changed
	userInteraction  = map[string]float64{"N": 0.85, "R": 0.62}
	impactWeight     = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

// BaseScore computes a v3.0 or v3.1 vector's base score. ok is false for any
// other version.
func (v Vector) BaseScore() (score float64, ok bool) {
	if v.version != V30 && v.version != V31 {
		return 0, false
	}
	iss := 1 - (1-impactWeight[v.Metric("C")])*(1-impactWeight[v.Metric("I")])*(1-impactWeight[v.Metric("A")])
	changed := v.Metric("S") == "C"

	impact := 6.42 * iss
	pr := privileges
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
		pr = privilegesScoped
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * attackVector[v.Metric("AV")] * attackComplexity[v.Metric("AC")] *
		pr[v.Metric("PR")] * userInteraction[v.Metric("UI")]
	if changed {
		return roundup(math.Min(1.08*(impact+exploitability), 10)), true
	}
	return roundup(math.Min(impact+exploitability, 10)), true
}

// roundup is the v3.1 Roundup: the smallest number with one decimal place
// that is not below x. It works on integers so that floating-point error
// (0.1+0.2 = 0.30000000000000004) does not round 0.3 up to 0.4. v3.0 defines
// the same function without the correction.
func roundup(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}

// ScoreCheck is the result of checking a supplied score against its vector.
type ScoreCheck struct {
	// Verified is true when the vector's score could be computed and the
	// comparison means something.
	Verified bool
	// Consistent is true when Verified and the supplied score is the
	// vector's score.
	Consistent bool
	// Computed is the vector's base score, when it could be computed.
	Computed float64
	// Reason says why the score is not verified or not consistent.
	Reason string
}

// CheckScore checks whether score is the score v implies. A v3 base score is
// computed; a score that matches it is consistent. A score that does not
// match is inconsistent when v sets only base metrics, and unverified when v
// also sets temporal or environmental metrics, since it may be one of those
// scores. v4.0 scores are not computed, so a v4.0 score is never verified.
func (v Vector) CheckScore(score float64) ScoreCheck {
	computed, ok := v.BaseScore()
	switch {
	case !ok:
		return ScoreCheck{Reason: fmt.Sprintf("CVSS %s scores are not computed", v.version)}
	case math.Abs(score-computed) < 1e-9:
		return ScoreCheck{Verified: true, Consistent: true, Computed: computed}
	case v.setsOptional():
		return ScoreCheck{Computed: computed, Reason: fmt.Sprintf(
			"%.1f is not the base score %.1f and may be a temporal or environmental score, which are not computed", score, computed)}
	}
	return ScoreCheck{Verified: true, Computed: computed, Reason: fmt.Sprintf(
		"the vector's base score is %.1f, not %.1f", computed, score)}
}
