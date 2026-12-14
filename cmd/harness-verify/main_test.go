package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"go/build"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditchain"
	"tester-harness/internal/auditverify"
)

type instanceSigner struct{ priv ed25519.PrivateKey }

func (s instanceSigner) Sign(kind string, sub any, at time.Time) (attest.Envelope, error) {
	return attest.SignInstance(s.priv, kind, sub, at)
}

// bundleFile writes a small honest bundle and returns its path, the instance
// key's id, and a witness checkpoint of its head.
func bundleFile(t *testing.T) (path, keyID string, witness attest.Envelope) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	row := auditchain.Row{ID: 1, EventType: "tool_call", Source: "agent", EngagementID: 3, Payload: `{}`, CreatedAt: time.Unix(1, 0).UTC()}
	leaf := auditchain.Leaf(row)
	e := auditchain.Entry{Version: auditchain.V2, RowID: 1, Row: &row, Leaf: leaf, Hash: auditchain.Link("", leaf)}
	line, err := auditchain.LineOf(e)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := json.Marshal(line)
	witness, err = attest.SignInstance(priv, attest.KindChainCheckpoint, map[string]any{"row_id": 1, "head_hash": e.Hash}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := json.Marshal(auditbundle.Instance{KeyID: attest.KeyID(pub), Algorithm: "ed25519", PublicKey: pub})
	m := auditbundle.Manifest{Depth: "audit", Engagement: auditbundle.Engagement{ID: 3, Name: "web"}, ExportedAt: "2026-01-02T03:04:05Z",
		Segment: auditbundle.Segment{FirstRowID: 1, LastRowID: 1, HeadHash: e.Hash}}
	var b bytes.Buffer
	if _, err := auditbundle.Write(&b, m, []auditbundle.Content{
		{Kind: auditbundle.KindChain, Data: append(chain, '\n'), Records: 1},
		{Kind: auditbundle.KindOperators, Data: []byte(`{"operators":[]}`), Records: 1},
		{Kind: auditbundle.KindInstance, Data: inst, Records: 1},
	}, instanceSigner{priv}); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "bundle.tar")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, attest.KeyID(pub), witness
}

func verify(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestHonestBundle(t *testing.T) {
	t.Parallel()
	path, keyID, _ := bundleFile(t)
	code, out, _ := verify("--trust-instance", keyID, path)
	if code != 0 || !strings.Contains(out, "Instance key: pinned") || !strings.Contains(out, "Result: every check passed") ||
		!strings.Contains(out, "PASS  chain") || !strings.Contains(out, "Operator keys: not pinned") {
		t.Errorf("pinned = %d:\n%s", code, out)
	}
	code, out, _ = verify(path)
	if code != 0 || !strings.Contains(out, "NOT pinned") || !strings.Contains(out, "SKIP  instance key") {
		t.Errorf("unpinned = %d:\n%s", code, out)
	}
	code, out, _ = verify("--json", "--trust-instance", keyID, "--trust-operator", "k1", path)
	var r struct {
		InstancePinned  bool `json:"instance_pinned"`
		OperatorsPinned bool `json:"operators_pinned"`
		Checks          []struct {
			Name    string `json:"name"`
			Outcome string `json:"outcome"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &r); code != 0 || err != nil || !r.InstancePinned || !r.OperatorsPinned || len(r.Checks) < 10 {
		t.Errorf("json = %d %v: %s", code, err, out)
	}
}

func TestFailuresExitOne(t *testing.T) {
	t.Parallel()
	path, _, _ := bundleFile(t)
	if code, out, _ := verify("--trust-instance", strings.Repeat("0", 64), path); code != 1 || !strings.Contains(out, "FAIL  instance key") ||
		!strings.Contains(out, "checks failed") {
		t.Errorf("another instance key = %d:\n%s", code, out)
	}
	raw, _ := os.ReadFile(path)
	i := bytes.Index(raw, []byte(`"event_type":"tool_call"`))
	raw[i+14] = 'T'
	flipped := filepath.Join(t.TempDir(), "flipped.tar")
	if err := os.WriteFile(flipped, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := verify(flipped); code != 1 || !strings.Contains(out, "FAIL  archive") {
		t.Errorf("a flipped byte = %d:\n%s", code, out)
	}
}

func TestWitnesses(t *testing.T) {
	t.Parallel()
	path, keyID, witness := bundleFile(t)
	dir := t.TempDir()
	env, _ := json.Marshal(witness)
	alert, _ := json.Marshal(map[string]any{"kind": "chain_checkpoint", "event": map[string]any{"payload": map[string]any{"envelope": witness}}})
	record, _ := json.Marshal(map[string]any{"id": 1, "envelope": witness})
	for name, body := range map[string][]byte{"envelope": env, "alert": alert, "record": record} {
		file := filepath.Join(dir, name+".json")
		if err := os.WriteFile(file, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, errOut := verify("--trust-instance", keyID, "--checkpoint", file, path); code != 0 || !strings.Contains(out, "1 witnesses agree") {
			t.Errorf("a witness as %s = %d:\n%s%s", name, code, out, errOut)
		}
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"kind":"other"}`), 0o600)
	if code, _, errOut := verify("--checkpoint", bad, path); code != 2 || !strings.Contains(errOut, "not a checkpoint envelope") {
		t.Errorf("a file that is no witness = %d %s", code, errOut)
	}
	_ = os.WriteFile(bad, []byte(`{`), 0o600)
	if code, _, _ := verify("--checkpoint", bad, path); code != 2 {
		t.Errorf("a witness that is not JSON = %d", code)
	}
	if code, _, _ := verify("--checkpoint", filepath.Join(dir, "absent"), path); code != 2 {
		t.Errorf("a missing witness = %d", code)
	}
}

func TestUnreadableInputsExitTwo(t *testing.T) {
	t.Parallel()
	garbage := filepath.Join(t.TempDir(), "garbage.tar")
	_ = os.WriteFile(garbage, bytes.Repeat([]byte("x"), 2048), 0o600)
	for name, args := range map[string][]string{
		"no bundle":       {},
		"two bundles":     {"a", "b"},
		"an unknown flag": {"--nope", "a"},
		"a missing file":  {filepath.Join(t.TempDir(), "absent.tar")},
		"not a bundle":    {garbage},
	} {
		if code, _, _ := verify(args...); code != 2 {
			t.Errorf("%s = %d, want 2", name, code)
		}
	}
}

// The verifier and everything it imports from this module stay offline: no
// database, network or harness packages.
func TestImportsStayOffline(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{"tester-harness/internal/attest": true, "tester-harness/internal/auditbundle": true,
		"tester-harness/internal/auditchain": true, "tester-harness/internal/auditverify": true,
		"tester-harness/internal/subject": true, "tester-harness/internal/canonjson": true}
	seen := map[string]bool{}
	var walk func(dir, from string)
	walk = func(dir, from string) {
		pkg, err := build.ImportDir(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range pkg.Imports {
			switch {
			case seen[path]:
			case strings.HasPrefix(path, "tester-harness/"):
				seen[path] = true
				if !allowed[path] {
					t.Errorf("%s imports %s", from, path)
					continue
				}
				walk(filepath.Join("..", "..", strings.TrimPrefix(path, "tester-harness/")), path)
			case strings.Contains(path, ".") || path == "net" || strings.HasPrefix(path, "net/") || path == "database/sql":
				t.Errorf("%s imports %s", from, path)
			}
		}
	}
	walk(".", "harness-verify")
}

// The summary names the bundle's depth and fits every check's name.
func TestSummaryNamesTheDepth(t *testing.T) {
	var out bytes.Buffer
	if err := summarise(&out, auditverify.Report{Engagement: auditbundle.Engagement{ID: 3, Name: "web"}, Depth: auditbundle.DepthFull,
		Checks: []auditverify.Check{{Name: "archive", Outcome: auditverify.Pass, Detail: "ok"},
			{Name: "authorization document", Outcome: auditverify.Skip, Detail: "not held"}}}); err != nil {
		t.Fatalf("summarise: %v", err)
	}
	if s := out.String(); !strings.HasPrefix(s, `Full bundle of engagement 3 "web"`) ||
		!strings.Contains(s, "  PASS  archive                ok\n") || !strings.Contains(s, "  SKIP  authorization document not held\n") {
		t.Errorf("summary =\n%s", s)
	}
}
