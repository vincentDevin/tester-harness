package proof

// Strength grades how much weight a held proof predicate carries. It is a
// reporting "depth" signal only and never influences whether a predicate held.
type Strength string

const (
	// StrengthNone means no predicate was declared (or the kind is unknown).
	StrengthNone Strength = "none"

	// StrengthModerate means the evidence could plausibly be incidental.
	StrengthModerate Strength = "moderate"

	// StrengthStrong means the evidence is hard to produce by accident.
	StrengthStrong Strength = "strong"
)

// Strength grades a predicate Kind. KindSessionOpened and KindOutputMatches are
// StrengthStrong (a live session or an anchored regex match are hard evidence);
// KindOutputContains is StrengthModerate (a substring can appear incidentally);
// KindNone and any unknown kind are StrengthNone.
func (k Kind) Strength() Strength {
	switch k {
	case KindSessionOpened, KindOutputMatches:
		return StrengthStrong
	case KindOutputContains:
		return StrengthModerate
	default:
		return StrengthNone
	}
}

// Label returns a short human label for a Strength: "no proof", "moderate" or
// "strong". Unknown values are labelled "no proof".
func (s Strength) Label() string {
	switch s {
	case StrengthStrong:
		return "strong"
	case StrengthModerate:
		return "moderate"
	default:
		return "no proof"
	}
}
