package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func testPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(1, 1, color.RGBA{R: 200, A: 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type stubFindingStore map[int64]int64 // finding → engagement

func (s stubFindingStore) GetFinding(_ context.Context, id int64) (pgdb.Finding, error) {
	eng, ok := s[id]
	if !ok {
		return pgdb.Finding{}, pgdb.ErrNotFound
	}
	return pgdb.Finding{ID: id, EngagementID: eng}, nil
}

type stubRoEStore struct {
	doc string
	err error
}

func (s stubRoEStore) Current(context.Context, int64) (pgdb.RoEDocument, error) {
	return pgdb.RoEDocument{Document: json.RawMessage(s.doc)}, s.err
}

type indexed struct {
	blob pgdb.EvidenceBlob
	ref  pgdb.EvidenceRef
}

type stubIndex struct {
	err  error
	rows []indexed
}

func (s *stubIndex) Record(_ context.Context, b pgdb.EvidenceBlob, r pgdb.EvidenceRef) error {
	s.rows = append(s.rows, indexed{b, r})
	return s.err
}

const screenshotsOn = `{"schema_version": 2, "scope": {"cidrs": ["198.51.100.0/24"]}, "evidence": {"screenshots": true}}`

// screenshotFixture is capture_screenshot over a real gate and evidence
// store, with the prober replaced.
type screenshotFixture struct {
	d       screenshotDeps
	index   *stubIndex
	bus     *captureBus
	store   *evidence.Store
	png     []byte
	stderr  string
	runErr  error
	ran     [][]string
	ranWith sandbox.Config
}

func newScreenshotFixture(t *testing.T) *screenshotFixture {
	t.Helper()
	store, err := evidence.New(t.TempDir(), evidence.DefaultMaxBlobBytes, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	log := zap.NewNop()
	gate := execgate.NewExecutor(&config.SecurityConfig{}, sandbox.Config{}, mcp.NewServer(log), log)
	f := &screenshotFixture{index: &stubIndex{}, bus: &captureBus{}, store: store, png: testPNG(t, 640, 480)}
	f.d = screenshotDeps{
		gate: gate.GateShellCommand, defaultSandbox: sandbox.Config{Enabled: true, ContainerName: "sbx", DockerBin: "docker"},
		findings: stubFindingStore{11: 7, 12: 8}, roes: stubRoEStore{doc: screenshotsOn},
		store: store, index: f.index, bus: f.bus, logger: log,
		probe: func(_ context.Context, cfg sandbox.Config, args []string, _ int64) ([]byte, string, error) {
			f.ran, f.ranWith = append(f.ran, args), cfg
			return f.png, f.stderr, f.runErr
		},
	}
	return f
}

// shotCtx binds engagement 7 with scope 198.51.100.0/24 and .example.org.
func shotCtx(st sandbox.EngagementState) context.Context {
	if st.Scope.IsEmpty() {
		st.Scope = sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}, Hostnames: []string{".example.org"}}
	}
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "", st)
	return sandbox.WithBinder(context.Background(), b)
}

func resultText(r *toolapi.ToolResult) string {
	if r == nil || len(r.Content) == 0 {
		return ""
	}
	return r.Content[0].Text
}

func TestCaptureScreenshotKeepsMetadataOnly(t *testing.T) {
	f := newScreenshotFixture(t)
	res := f.d.capture(shotCtx(sandbox.EngagementState{}), map[string]any{
		"url": "https://app.example.org/login?next=/admin", "finding_id": 11.0, "full_page": true, "width": 1440.0, "wait_ms": 0.0,
	})
	if res.IsError {
		t.Fatalf("capture: %s", resultText(res))
	}
	var out struct {
		Evidence string `json:"evidence"`
		Bytes    int64  `json:"bytes"`
		Width    int    `json:"width"`
		Height   int    `json:"height"`
		Host     string `json:"host"`
		Finding  int64  `json:"finding_id"`
	}
	if err := json.Unmarshal([]byte(resultText(res)), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Evidence, "sha256:") || out.Width != 640 || out.Height != 480 || out.Host != "app.example.org" ||
		out.Finding != 11 || out.Bytes != int64(len(f.png)) {
		t.Errorf("result = %+v", out)
	}
	if strings.Contains(resultText(res), "iVBOR") || len(resultText(res)) > 400 {
		t.Error("the image reached the agent")
	}
	stored, err := f.store.Get(out.Evidence)
	if err != nil || !bytes.Equal(stored, f.png) {
		t.Errorf("the stored blob is not the capture byte for byte: %v", err)
	}
	if len(f.index.rows) != 1 {
		t.Fatalf("indexed %d rows", len(f.index.rows))
	}
	row := f.index.rows[0]
	if row.ref != (pgdb.EvidenceRef{EngagementID: 7, Kind: pgdb.EvidenceKindScreenshot, RefTable: pgdb.EvidenceRefVulnerabilities, RefID: "11", Basis: pgdb.EvidenceBasisCited}) ||
		row.blob.MediaType != evidence.MediaPNG || row.blob.Redacted {
		t.Errorf("indexed %+v", row)
	}
	ev := f.bus.last()
	if ev.Type != events.TypeScreenshotCaptured || ev.EngagementID != 7 || ev.Payload["host"] != "app.example.org" || ev.Payload["finding_id"] != int64(11) {
		t.Errorf("published %+v", ev)
	}
	if raw, _ := json.Marshal(ev); strings.Contains(string(raw), "/login") || strings.Contains(string(raw), "next=") {
		t.Errorf("the event carries the URL, not only its host: %s", raw)
	}
	args := f.ran[0]
	for _, want := range []string{"-url", "https://app.example.org/login?next=/admin", "-full-page", "-width", "1440", "-wait-ms", "0", "-allow"} {
		if !slices.Contains(args, want) {
			t.Errorf("probe args %q lack %q", args, want)
		}
	}
	if allow := args[slices.Index(args, "-allow")+1]; allow != ".example.org,198.51.100.0/24" {
		t.Errorf("allowed %q, want the scope's hosts and networks", allow)
	}
	if f.ranWith.ContainerName != "sbx" {
		t.Errorf("ran in %+v, want the engagement's sandbox", f.ranWith)
	}

	// Without a finding, the engagement keeps it.
	if res := f.d.capture(shotCtx(sandbox.EngagementState{}), map[string]any{"url": "http://198.51.100.7/"}); res.IsError {
		t.Fatal(resultText(res))
	}
	if ref := f.index.rows[1].ref; ref.RefTable != pgdb.EvidenceRefEngagements || ref.RefID != "7" || ref.Basis != pgdb.EvidenceBasisProduced {
		t.Errorf("an engagement's screenshot indexed as %+v", ref)
	}
	if slices.Contains(f.ran[1], "-full-page") || !slices.Contains(f.ran[1], "1280") {
		t.Errorf("defaults = %q", f.ran[1])
	}
}

func TestCaptureScreenshotRefusals(t *testing.T) {
	ok := map[string]any{"url": "https://app.example.org/"}
	for name, tc := range map[string]struct {
		ctx   context.Context
		args  map[string]any
		setup func(*screenshotFixture)
		want  string
		rule  string
	}{
		"no engagement":                {ctx: context.Background(), args: ok, want: "No active engagement"},
		"no url":                       {args: map[string]any{}, want: "url must be"},
		"not http":                     {args: map[string]any{"url": "file:///etc/passwd"}, want: "url must be"},
		"no host":                      {args: map[string]any{"url": "https:///x"}, want: "url must be"},
		"too narrow":                   {args: map[string]any{"url": "https://app.example.org/", "width": 100.0}, want: "width must be from 320"},
		"too tall":                     {args: map[string]any{"url": "https://app.example.org/", "height": 9000.0}, want: "height must be from 1"},
		"too long a wait":              {args: map[string]any{"url": "https://app.example.org/", "wait_ms": 20000.0}, want: "wait_ms must be"},
		"a width that is no int":       {args: map[string]any{"url": "https://app.example.org/", "width": "wide"}, want: "width must be"},
		"a bad finding id":             {args: map[string]any{"url": "https://app.example.org/", "finding_id": "x"}, want: "finding_id must be"},
		"another engagement's finding": {args: map[string]any{"url": "https://app.example.org/", "finding_id": 12.0}, want: "not one of this engagement's findings"},
		"a finding that is gone":       {args: map[string]any{"url": "https://app.example.org/", "finding_id": 99.0}, want: "not one of this engagement's findings"},
		"the clause off": {args: ok, setup: func(f *screenshotFixture) { f.d.roes = stubRoEStore{doc: `{"schema_version": 2}`} },
			want: "do not turn on evidence.screenshots", rule: ruleEvidenceNotPermitted},
		"no signed RoE": {args: ok, setup: func(f *screenshotFixture) { f.d.roes = stubRoEStore{err: pgdb.ErrNotFound} },
			want: "no signed Rules of Engagement", rule: ruleEvidenceNotPermitted},
		"an RoE that cannot be read": {args: ok, setup: func(f *screenshotFixture) { f.d.roes = stubRoEStore{err: errors.New("down")} },
			want: "could not be read", rule: ruleEvidenceNotPermitted},
		"no RoE store": {args: ok, setup: func(f *screenshotFixture) { f.d.roes = nil },
			want: "no Rules of Engagement can be read", rule: ruleEvidenceNotPermitted},
		"the local transport": {args: ok, setup: func(f *screenshotFixture) { f.d.defaultSandbox = sandbox.Config{} },
			want: "needs the sandbox", rule: execgate.RuleLocalTransport},
		"out of scope":         {args: map[string]any{"url": "https://elsewhere.example.net/"}, want: "rejected"},
		"a planned engagement": {ctx: shotCtx(sandbox.EngagementState{Planned: true}), args: ok, want: "planned"},
		"a held engagement":    {ctx: shotCtx(sandbox.EngagementState{Held: true, HoldReason: "client asked"}), args: ok, want: "on hold"},
		"a dry run":            {ctx: shotCtx(sandbox.EngagementState{Scope: sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}, Hostnames: []string{".example.org"}, DryRun: true}}), args: ok, want: "DRY RUN"},
		"a probe that failed": {args: ok, setup: func(f *screenshotFixture) {
			f.runErr, f.stderr = errors.New("exit status 1"), "screenshot-probe: refused requests to x\nscreenshot-probe: load: net::ERR_BLOCKED_BY_CLIENT"
		}, want: "ERR_BLOCKED_BY_CLIENT"},
		"an oversized capture": {args: ok, setup: func(f *screenshotFixture) { f.png = make([]byte, screenshotMaxBytes+1) }, want: "was not kept"},
		"not a PNG":            {args: ok, setup: func(f *screenshotFixture) { f.png = []byte("<html>not an image</html>") }, want: "did not produce a PNG"},
		"an index that failed": {args: ok, setup: func(f *screenshotFixture) { f.index.err = errors.New("down") }, want: "could not be attached"},
		"a disabled store":     {args: ok, setup: func(f *screenshotFixture) { f.d.store = (*evidence.Store)(nil) }, want: "evidence store is disabled"},
	} {
		f := newScreenshotFixture(t)
		if tc.setup != nil {
			tc.setup(f)
		}
		ctx := tc.ctx
		if ctx == nil {
			ctx = shotCtx(sandbox.EngagementState{})
		}
		ctx, refusal := execgate.WithRefusal(ctx)
		res := f.d.capture(ctx, tc.args)
		if res == nil || !strings.Contains(resultText(res), tc.want) {
			t.Errorf("%s: %q, want it to say %q", name, resultText(res), tc.want)
		}
		if tc.rule != "" && refusal.Rule() != tc.rule {
			t.Errorf("%s: the caller saw rule %q, want %q", name, refusal.Rule(), tc.rule)
		}
		if name != "a probe that failed" && name != "an oversized capture" && name != "not a PNG" &&
			name != "an index that failed" && name != "a disabled store" && len(f.ran) != 0 {
			t.Errorf("%s: the probe ran", name)
		}
		if name != "an index that failed" && f.bus.count() != 0 {
			t.Errorf("%s: an event was published", name)
		}
	}
}

func TestRegisterScreenshotTool(t *testing.T) {
	f := newScreenshotFixture(t)
	srv := mcp.NewServer(zap.NewNop())
	f.d.server = srv
	registerScreenshotTool(f.d)
	res, _, err := srv.CallTool(shotCtx(sandbox.EngagementState{}), mcp.ToolCaptureScreenshot, map[string]any{"url": "https://app.example.org/"})
	if err != nil || res.IsError {
		t.Fatalf("capture_screenshot: %v %s", err, resultText(res))
	}
}

// The prober runs in the sandbox as an unprivileged user, and what it
// writes past the limit is dropped rather than kept.
func TestProbeInSandbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake docker is a POSIX shell script")
	}
	dir := t.TempDir()
	log, bin := filepath.Join(dir, "calls.log"), filepath.Join(dir, "docker")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\n" +
		"case \"$*\" in *fail*) echo 'screenshot-probe: no browser' >&2; exit 1;; esac\n" +
		"head -c 100 /dev/zero\necho 'screenshot-probe: refused requests to x.example.net' >&2\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := sandbox.Config{Enabled: true, ContainerName: "sbx", DockerBin: bin}
	out, stderr, err := probeInSandbox(context.Background(), cfg, []string{"-url", "https://app.example.org/"}, 39)
	if err != nil || len(out) != 40 || !strings.Contains(stderr, "refused requests") {
		t.Fatalf("probe = %d bytes, %q, %v; want 40 kept", len(out), stderr, err)
	}
	calls, _ := os.ReadFile(log)
	if !strings.Contains(string(calls), "sbx setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp screenshot-probe -url https://app.example.org/") {
		t.Errorf("ran %q", calls)
	}
	if _, stderr, err := probeInSandbox(context.Background(), cfg, []string{"-url", "https://fail.example.org/"}, 10); err == nil || !strings.Contains(stderr, "no browser") {
		t.Errorf("a failing probe = %q, %v", stderr, err)
	}
}
