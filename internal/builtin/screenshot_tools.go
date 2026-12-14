package builtin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/png" // the capture is validated as a PNG
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// ruleEvidenceNotPermitted refuses a capture the signed RoE does not allow.
const ruleEvidenceNotPermitted = "evidence_not_permitted"

// Bounds on a capture, as the prober enforces them.
const (
	screenshotMinWidth  = 320
	screenshotMaxWidth  = 3840
	screenshotMaxHeight = 8192
	screenshotMaxWaitMS = 15000
	screenshotTimeout   = 40 * time.Second
	screenshotMaxBytes  = evidence.DefaultMaxBlobBytes
)

// screenshotDeps are what capture_screenshot reads and writes.
type screenshotDeps struct {
	server         *mcp.Server
	gate           ShellGate
	defaultSandbox sandbox.Config
	findings       interface {
		GetFinding(ctx context.Context, id int64) (pgdb.Finding, error)
	}
	roes interface {
		Current(ctx context.Context, engagementID int64) (pgdb.RoEDocument, error)
	}
	store interface {
		PutBlob(data []byte, mediaType string) (evidence.Ref, error)
	}
	index interface {
		Record(ctx context.Context, b pgdb.EvidenceBlob, r pgdb.EvidenceRef) error
	}
	bus    events.Bus
	logger *zap.Logger
	// probe runs screenshot-probe with args in the sandbox and returns at
	// most limit+1 bytes of its output and what it said on stderr.
	probe func(ctx context.Context, cfg sandbox.Config, args []string, limit int64) ([]byte, string, error)
}

func registerScreenshotTool(d screenshotDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolCaptureScreenshot,
		ShortDescription: "Capture a PNG of an in-scope web page as evidence",
		Description: "Render an in-scope web page in your sandbox's browser and keep a PNG of it as evidence, attached to a " +
			"finding when you give finding_id. You get back its evidence address, size and dimensions, never the image. " +
			"The page loads only from its own host and the engagement's scope; other requests are refused. The call is " +
			"gated like any command that reaches a target, and runs only when the signed Rules of Engagement turn on " +
			"evidence.screenshots. A screenshot cannot be secret-masked: it records whatever the page shows.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url":        map[string]interface{}{"type": "string", "description": "The page, an http or https URL in scope"},
				"finding_id": map[string]interface{}{"type": "integer", "description": "Attach the screenshot to this finding of the engagement"},
				"full_page":  map[string]interface{}{"type": "boolean", "description": "Capture the whole page, cut at 8192 pixels (default: the viewport)"},
				"width":      map[string]interface{}{"type": "integer", "description": "Viewport width, 320 to 3840 (default 1280)"},
				"height":     map[string]interface{}{"type": "integer", "description": "Viewport height, up to 8192 (default 800)"},
				"wait_ms":    map[string]interface{}{"type": "integer", "description": "Wait after the page loads, up to 15000 ms (default 1000)"},
			},
			"required": []string{"url"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		return d.capture(ctx, args), nil
	})
}

type screenshotArgs struct {
	page          *url.URL
	findingID     int64
	full          bool
	width, height int
	waitMS        int
}

func (d screenshotDeps) capture(ctx context.Context, raw map[string]interface{}) *toolapi.ToolResult {
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	if engID == 0 {
		return errResult("No active engagement. Call start_engagement first: a screenshot is evidence of an engagement.")
	}
	a, msg := parseScreenshotArgs(raw)
	if msg != "" {
		return errResult(msg)
	}
	if why := d.screenshotsPermitted(ctx, engID); why != "" {
		execgate.NoteRefusal(ctx, ruleEvidenceNotPermitted)
		return errResult("Screenshots are not permitted here: " + why + ". The operator turns them on by signing Rules of " +
			"Engagement with evidence.screenshots: true.")
	}
	if a.findingID != 0 {
		f, err := d.findings.GetFinding(ctx, a.findingID)
		if err != nil || f.EngagementID != engID {
			return errResult(fmt.Sprintf("Finding #%d is not one of this engagement's findings.", a.findingID))
		}
	}
	cfg := engagementSandbox(ctx, d.defaultSandbox)
	if sandbox.DeriveTransport(cfg) == sandbox.TransportLocal {
		// The page must be fetched through the sandbox's egress; a browser on
		// the harness host would bypass it.
		execgate.NoteRefusal(ctx, execgate.RuleLocalTransport)
		return errResult("capture_screenshot needs the sandbox: it renders the page there, so the request leaves through the " +
			"sandbox's egress. Enable the sandbox to capture screenshots.")
	}
	args := a.probeArgs()
	ua := opsecprofile.ConfiguredUA()
	if ua == "" {
		ua = opsecprofile.IdentityForContext(ctx).UserAgent
	}
	args = append(args, "-user-agent", ua)
	if d.gate != nil {
		// Quote the UA in the gate's shell line so its spaces and punctuation
		// are not tokenized as targets; it is one header value, not a target.
		gateLine := append(append([]string{}, a.probeArgs()...), "-user-agent", strconv.Quote(ua))
		if blocked := d.gate(ctx, mcp.ToolCaptureScreenshot, "screenshot-probe "+strings.Join(gateLine, " ")); blocked != nil {
			return blocked
		}
	}
	scope, _ := sandbox.ScopeFromContext(ctx)
	if allow := append(append([]string{}, scope.Hostnames...), scope.CIDRs...); len(allow) > 0 {
		args = append(args, "-allow", strings.Join(allow, ","))
	}

	ctx, cancel := context.WithTimeout(ctx, screenshotTimeout)
	defer cancel()
	png, stderr, err := d.probe(ctx, cfg, args, screenshotMaxBytes)
	if err != nil {
		return errResult(fmt.Sprintf("The capture failed: %v. %s", err, lastLine(stderr)))
	}
	if int64(len(png)) > screenshotMaxBytes {
		return errResult(fmt.Sprintf("The capture is over %d bytes and was not kept. Capture the viewport, or a smaller one.", screenshotMaxBytes))
	}
	cfgImg, format, err := image.DecodeConfig(bytes.NewReader(png))
	if err != nil || format != "png" {
		return errResult("The capture did not produce a PNG, so nothing was kept.")
	}
	ref, err := d.store.PutBlob(png, evidence.MediaPNG)
	if err != nil {
		return errResult(fmt.Sprintf("The screenshot could not be stored: %v", err))
	}
	if ref.SHA256 == "" {
		return errResult("The evidence store is disabled, so the screenshot was not kept.")
	}
	refRow := pgdb.EvidenceRef{EngagementID: engID, Kind: pgdb.EvidenceKindScreenshot, RefTable: pgdb.EvidenceRefEngagements,
		RefID: strconv.FormatInt(engID, 10), Basis: pgdb.EvidenceBasisProduced}
	if a.findingID != 0 {
		refRow.RefTable, refRow.RefID, refRow.Basis = pgdb.EvidenceRefVulnerabilities, strconv.FormatInt(a.findingID, 10), pgdb.EvidenceBasisCited
	}
	if err := d.index.Record(ctx, pgdb.EvidenceBlob{SHA256: ref.SHA256, Bytes: ref.Bytes, MediaType: ref.MediaType,
		Truncated: ref.Truncated, Redacted: ref.Redacted}, refRow); err != nil {
		d.logger.Warn("A screenshot was stored but not indexed", zap.Int64("engagement_id", engID), zap.String("sha256", ref.SHA256), zap.Error(err))
		return errResult(fmt.Sprintf("The screenshot was stored as sha256:%s but could not be attached: %v", ref.SHA256, err))
	}
	host := a.page.Hostname()
	if d.bus != nil {
		source, connID := sourceFromContext(ctx)
		payload := map[string]any{"sha256": ref.SHA256, "host": host, "bytes": ref.Bytes, "width": cfgImg.Width, "height": cfgImg.Height}
		if a.findingID != 0 {
			payload["finding_id"] = a.findingID
		}
		d.bus.Publish(events.ActivityEvent{
			Type: events.TypeScreenshotCaptured, Source: source, ConnID: connID, Status: events.StatusCompleted,
			ToolName: mcp.ToolCaptureScreenshot, EngagementID: engID,
			Title: fmt.Sprintf("Screenshot of %s kept as evidence (%dx%d)", host, cfgImg.Width, cfgImg.Height), Payload: payload,
		})
	}
	out := map[string]any{"evidence": "sha256:" + ref.SHA256, "bytes": ref.Bytes, "width": cfgImg.Width, "height": cfgImg.Height, "host": host}
	if a.findingID != 0 {
		out["finding_id"] = a.findingID
	}
	return jsonResult(out)
}

// screenshotsPermitted is why the engagement's signed RoE does not allow
// screenshots, or "" when it does.
func (d screenshotDeps) screenshotsPermitted(ctx context.Context, engID int64) string {
	if d.roes == nil {
		return "no Rules of Engagement can be read on this deployment"
	}
	current, err := d.roes.Current(ctx, engID)
	if errors.Is(err, pgdb.ErrNotFound) {
		return "the engagement has no signed Rules of Engagement"
	}
	if err != nil {
		return "its Rules of Engagement could not be read"
	}
	doc, err := roe.Parse(current.Document)
	if err != nil || doc.Evidence == nil || !doc.Evidence.Screenshots {
		return "the signed Rules of Engagement do not turn on evidence.screenshots"
	}
	return ""
}

func parseScreenshotArgs(raw map[string]interface{}) (screenshotArgs, string) {
	a := screenshotArgs{width: 1280, height: 800, waitMS: 1000, full: boolArg(raw["full_page"])}
	u, err := url.Parse(strings.TrimSpace(stringArg(raw["url"])))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return a, "url must be an absolute http or https URL."
	}
	a.page = u
	if v, ok := raw["finding_id"]; ok && v != nil {
		id := optionalInt64(v)
		if id == nil {
			return a, "finding_id must be the id of one of this engagement's findings."
		}
		a.findingID = *id
	}
	for _, b := range []struct {
		key      string
		into     *int
		min, max int
	}{
		{"width", &a.width, screenshotMinWidth, screenshotMaxWidth},
		{"height", &a.height, 1, screenshotMaxHeight},
		{"wait_ms", &a.waitMS, 0, screenshotMaxWaitMS},
	} {
		v, ok := raw[b.key]
		if !ok || v == nil {
			continue
		}
		n, isInt := toInt64(v)
		if !isInt || n < int64(b.min) || n > int64(b.max) {
			return a, fmt.Sprintf("%s must be from %d to %d.", b.key, b.min, b.max)
		}
		*b.into = int(n)
	}
	return a, ""
}

// probeArgs are the prober's arguments, without the derived allow-list.
func (a screenshotArgs) probeArgs() []string {
	args := []string{"-url", a.page.String(), "-width", strconv.Itoa(a.width), "-height", strconv.Itoa(a.height),
		"-wait-ms", strconv.Itoa(a.waitMS)}
	if a.full {
		args = append(args, "-full-page")
	}
	return args
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return truncate(s, 300)
}

// probeInSandbox runs screenshot-probe in the sandbox as an unprivileged
// user, keeping at most limit+1 bytes of the PNG it writes.
func probeInSandbox(ctx context.Context, cfg sandbox.Config, args []string, limit int64) ([]byte, string, error) {
	argv := append([]string{"--reuid=65534", "--regid=65534", "--clear-groups", "env", "HOME=/tmp", "screenshot-probe"}, args...)
	cmd := sandbox.Command(ctx, cfg, "setpriv", argv...)
	out, errOut := &cappedBuffer{limit: limit + 1}, &cappedBuffer{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errOut
	err := cmd.Run()
	return out.Bytes(), errOut.String(), err
}

// cappedBuffer keeps the first limit bytes written to it and drops the
// rest, so a writer that goes on never blocks and never grows it. The
// buffer is a field, not embedded: an embedded bytes.Buffer would lend its
// ReadFrom to io.Copy, which would then bypass the cap.
type cappedBuffer struct {
	buf   bytes.Buffer
	limit int64
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.limit - int64(c.buf.Len()); room > 0 {
		_, _ = c.buf.Write(p[:min(int64(len(p)), room)])
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *cappedBuffer) String() string { return c.buf.String() }
