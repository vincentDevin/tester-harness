package alerting

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// D5's acceptance says existing generic/Discord output must stay
// byte-identical. No goldens existed to compare against, so these CREATE them:
// the first run pinned current behaviour, every run after is a regression gate.
//
// Being straight about what that does and does not prove — a golden written
// after a change cannot, by itself, prove the change was inert. What backs the
// byte-identical claim here is that the generic and Discord bodies are produced
// by exactly the code they were before (the marshal block and discordPayload
// are untouched; only the dispatch around them became a switch). Stored
// formats are limited to Formats by ValidateTarget on every surface and by
// the column's CHECK; values stored earlier were rewritten to the branch they
// already took.
var updateGolden = flag.Bool("update-golden", false, "rewrite alerting goldens")

func goldenAlert() Alert {
	return buildAlert(KindVulnerability, "critical", events.ActivityEvent{
		ID:           "evt-golden",
		Type:         events.TypeVulnerabilityRecorded,
		Source:       events.SourceAgent,
		ToolName:     "record_vulnerability",
		EngagementID: 3,
		TargetID:     "target-1",
		Title:        "SQL injection in /login",
		Severity:     "critical",
		CreatedAt:    time.Unix(1_700_000_000, 0).UTC(),
		Payload:      map[string]any{"finding_id": int64(11)},
	})
}

func goldenStreamAlert() Alert {
	return buildAlert(KindExploitAttempted, "info", events.ActivityEvent{
		ID:           "evt-stream",
		Type:         events.TypeExploitAttempted,
		Source:       events.SourceMCPExternal,
		ToolName:     "run_exploit",
		EngagementID: 3,
		CreatedAt:    time.Unix(1_700_000_000, 0).UTC(),
		Payload: map[string]any{
			events.PayloadAttemptID:   int64(42),
			events.PayloadTechnique:   "exploit/windows/smb/psexec",
			events.PayloadATTCKID:     "T1210",
			events.PayloadTargetAsset: "10.0.0.5",
			events.PayloadMode:        "executed",
			events.PayloadOutcome:     "inconclusive",
		},
	})
}

func assertGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update-golden to create)", path, err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Errorf("%s changed.\n--- want ---\n%s\n--- got ---\n%s", name, want, got)
	}
}

func indented(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, body, "", "  "); err != nil {
		// CEF is not JSON; return it verbatim.
		return body
	}
	return buf.Bytes()
}

// TestGoldenGenericPayload pins the generic JSON webhook body. This is the
// format every existing target uses, so a diff here is a breaking change to
// somebody's integration.
func TestGoldenGenericPayload(t *testing.T) {
	body, sig := buildPayload(pgdb.AlertWebhook{Format: "generic"}, goldenAlert())
	if sig != "" {
		t.Errorf("unsigned target produced a signature: %q", sig)
	}
	assertGolden(t, "generic.golden.json", indented(t, body))
}

// TestGoldenDiscordPayload pins the Discord embed.
func TestGoldenDiscordPayload(t *testing.T) {
	body, _ := buildPayload(pgdb.AlertWebhook{
		Format: "discord", DiscordUsername: "tester-harness", DiscordAvatarURL: "https://example.invalid/a.png",
	}, goldenAlert())
	assertGolden(t, "discord.golden.json", indented(t, body))
}

// TestGoldenCEFRecords pins the new format for both an alert-shaped event and a
// technique-level one.
func TestGoldenCEFRecords(t *testing.T) {
	body, _ := buildPayload(pgdb.AlertWebhook{Format: FormatCEFName}, goldenAlert())
	assertGolden(t, "cef-vulnerability.golden.txt", body)

	body, _ = buildPayload(pgdb.AlertWebhook{Format: FormatCEFName}, goldenStreamAlert())
	assertGolden(t, "cef-exploit-attempted.golden.txt", body)
}

// TestUnknownFormatFallsBackToGeneric: alert_webhooks.format has no CHECK
// constraint, so a row can hold anything. An unrecognised value must behave
// exactly as generic did before this change, not silently send nothing.
func TestUnknownFormatFallsBackToGeneric(t *testing.T) {
	generic, _ := buildPayload(pgdb.AlertWebhook{Format: "generic"}, goldenAlert())
	weird, _ := buildPayload(pgdb.AlertWebhook{Format: "not-a-format"}, goldenAlert())
	empty, _ := buildPayload(pgdb.AlertWebhook{}, goldenAlert())

	if !bytes.Equal(generic, weird) {
		t.Errorf("an unrecognised format did not fall back to generic:\n%s", weird)
	}
	if !bytes.Equal(generic, empty) {
		t.Errorf("an empty format did not fall back to generic:\n%s", empty)
	}
}

// TestSigningStillAppliesToGenericAndCEF, and never to Discord (which has no
// header to carry it and whose body shape is Discord's, not ours).
func TestSigningStillAppliesToGenericAndCEF(t *testing.T) {
	for _, format := range []string{"generic", FormatCEFName} {
		_, sig := buildPayload(pgdb.AlertWebhook{Format: format, Secret: "s3cret"}, goldenAlert())
		if sig == "" {
			t.Errorf("format %q with a secret produced no signature", format)
		}
	}
	if _, sig := buildPayload(pgdb.AlertWebhook{Format: "discord", Secret: "s3cret"}, goldenAlert()); sig != "" {
		t.Errorf("discord produced a signature: %q", sig)
	}
}
