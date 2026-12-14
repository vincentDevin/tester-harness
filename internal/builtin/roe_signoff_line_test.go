package builtin

import (
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

func TestSignoffLine(t *testing.T) {
	key := strings.Repeat("ab", 32)
	if got := signoffLine(pgdb.RoEDocument{SignedBy: "alice", Assurance: pgdb.AssuranceSigned, KeyID: key}); got != "signed by alice, key abababababab…, signature verified" {
		t.Errorf("signed = %q", got)
	}
	if got := signoffLine(pgdb.RoEDocument{SignedBy: "op", Assurance: pgdb.AssuranceAttested}); got != "attested by op, unsigned" {
		t.Errorf("attested = %q", got)
	}
}
