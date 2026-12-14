package findings

import "testing"

var all = []string{Open, Confirmed, Remediated, AcceptedRisk, FalsePositive}

func TestAllowed(t *testing.T) {
	t.Parallel()
	allowed := map[[3]string]bool{}
	for actor, byFrom := range moves {
		for from, tos := range byFrom {
			for _, to := range tos {
				allowed[[3]string{actor, from, to}] = true
			}
		}
	}
	for _, actor := range []string{ActorOperator, ActorExploit, ActorRetest} {
		for _, from := range all {
			for _, to := range all {
				err := Allowed(actor, from, to, false)
				if want := allowed[[3]string{actor, from, to}]; (err == nil) != want {
					t.Errorf("%s %s→%s: err=%v, want allowed=%v", actor, from, to, err, want)
				}
			}
		}
	}
	if Allowed(ActorOperator, Remediated, Open, true) == nil {
		t.Error("a verified fix cannot be withdrawn by an operator")
	}
	if Allowed("bot", Open, Confirmed, false) == nil {
		t.Error("an unknown actor must be refused")
	}
	// The cases the design names explicitly.
	for _, c := range []struct {
		actor, from, to string
		ok              bool
	}{
		{ActorExploit, FalsePositive, Confirmed, false},
		{ActorExploit, AcceptedRisk, Confirmed, false},
		{ActorExploit, Remediated, Confirmed, true},
		{ActorRetest, Remediated, Confirmed, true},
		{ActorOperator, AcceptedRisk, FalsePositive, false},
	} {
		if (Allowed(c.actor, c.from, c.to, false) == nil) != c.ok {
			t.Errorf("%s %s→%s allowed should be %v", c.actor, c.from, c.to, c.ok)
		}
	}
}

func TestSets(t *testing.T) {
	t.Parallel()
	for _, s := range all {
		if Active(s) == Closed(s) {
			t.Errorf("%s must be exactly one of active or closed", s)
		}
	}
	if !Dismissed(AcceptedRisk) || !Dismissed(FalsePositive) || Dismissed(Remediated) {
		t.Error("Dismissed misclassifies")
	}
	if !IsRegression(Remediated, Confirmed) || IsRegression(Open, Confirmed) {
		t.Error("IsRegression misclassifies")
	}
}

func TestNeedsSignature(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{Open, AcceptedRisk, true}, {Confirmed, FalsePositive, true}, {AcceptedRisk, Open, true},
		{FalsePositive, Open, true}, {Open, Remediated, false}, {Remediated, Open, false}, {Open, Confirmed, false},
	} {
		if NeedsSignature(c.from, c.to) != c.want {
			t.Errorf("NeedsSignature(%s, %s) = %v", c.from, c.to, !c.want)
		}
	}
}

func TestSeverityRank(t *testing.T) {
	order := []string{" Critical", "HIGH", "medium", "low", "info", "nonsense", ""}
	for i := 1; i < 4; i++ {
		if SeverityRank(order[i-1]) <= SeverityRank(order[i]) {
			t.Errorf("%q does not rank above %q", order[i-1], order[i])
		}
	}
	for _, s := range order[4:] {
		if SeverityRank(s) != 0 {
			t.Errorf("%q ranks %d", s, SeverityRank(s))
		}
	}
}

func TestValidEvidenceGrade(t *testing.T) {
	t.Parallel()
	for _, g := range EvidenceGrades {
		if !ValidEvidenceGrade(g) {
			t.Errorf("ValidEvidenceGrade(%q) = false", g)
		}
	}
	for _, g := range []string{"", "bogus", "VERIFIED"} {
		if ValidEvidenceGrade(g) {
			t.Errorf("ValidEvidenceGrade(%q) = true, want false", g)
		}
	}
}
