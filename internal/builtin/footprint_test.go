package builtin

import (
	"context"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/opsecprofile"
)

func pocForTest() pgdb.PoCArtifact {
	return pgdb.PoCArtifact{Language: pgdb.PoCLanguageShell, Body: "echo hi"}
}

// The artifact paths the builtin tools create carry no fixed harness string
// and no internal engagement id, and two engagements get different names.
func TestBuiltinArtifactPathsCarryNoInternalIDs(t *testing.T) {
	idA := opsecprofile.NewIdentity([]byte("instance"), 123456)
	idB := opsecprofile.NewIdentity([]byte("instance"), 654321)
	ctxA := opsecprofile.WithIdentity(context.Background(), idA)
	ctxB := opsecprofile.WithIdentity(context.Background(), idB)
	cmdA := pocRunCommand(ctxA, pocForTest(), "app.example.com")
	cmdB := pocRunCommand(ctxB, pocForTest(), "app.example.com")
	for i, cmd := range []string{cmdA, cmdB} {
		if strings.Contains(cmd, "harness-poc") || strings.Contains(cmd, "tester-harness") {
			t.Errorf("poc %d carries a fixed harness path: %q", i, cmd)
		}
	}
	if cmdA == cmdB {
		t.Error("two engagements got the same PoC temp path")
	}
	if strings.Contains(cmdA, "123456") || strings.Contains(cmdB, "654321") {
		t.Error("an internal engagement id leaked into a PoC temp path")
	}
	if path := "/tmp/" + opsecprofile.ArtifactName(ctxA, "payload"); strings.Contains(path, "harness") || strings.Contains(path, "123456") {
		t.Errorf("payload artifact path leaks a fixed/internal value: %q", path)
	}
}
