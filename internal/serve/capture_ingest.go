package serve

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.uber.org/zap"

	"tester-harness/internal/capture"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/grpcwire"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

const (
	// exchangeMediaType is the evidence document an exchange is stored as.
	exchangeMediaType = "application/vnd.harness.http-exchange+json"
	ingestBatch       = 200
	ingestMaxBatches  = 20
	// windowKeep is how long a finished call's window still claims exchanges
	// a later drain finds.
	windowKeep = 2 * time.Minute
)

// captureIngest moves what a capturing engagement's proxy recorded into its
// evidence. After each of its tool calls finishes, the gateway's spool is
// drained; each exchange is checked against the engagement's scope again,
// stored as a masked evidence document and indexed with the tool run whose
// time window held it.
type captureIngest struct {
	drain func(ctx context.Context, engagementID int64, limit int) ([]capture.Exchange, error)
	// scope is what the engagement may reach (its gateway's policy without
	// the operator's hosts), and whether its RoE in force captures.
	scope func(ctx context.Context, engagementID int64) (capture.Scope, bool, error)
	store interface {
		PutBlob(data []byte, mediaType string) (evidence.Ref, error)
	}
	index interface {
		Record(ctx context.Context, in pgdb.RecordHTTPExchangeInput) (bool, error)
	}
	log *zap.Logger

	mu      sync.Mutex
	windows map[int64]map[string]window
	busy    map[int64]*sync.Mutex
	// wait, when set, is told each ingest is done.
	wait func()
}

// window is when a tool call ran; end is zero while it runs.
type window struct{ start, end time.Time }

// observe follows each engagement's tool calls and ingests once one ends.
func (c *captureIngest) observe(info toolapi.ExecInfo) {
	e := info.Exec
	if c == nil || e == nil || info.EngagementID == 0 {
		return
	}
	c.mu.Lock()
	if c.windows == nil {
		c.windows, c.busy = map[int64]map[string]window{}, map[int64]*sync.Mutex{}
	}
	runs := c.windows[info.EngagementID]
	if runs == nil {
		runs = map[string]window{}
		c.windows[info.EngagementID] = runs
	}
	finished := e.Status == events.StatusCompleted || e.Status == events.StatusFailed
	w := window{start: e.StartTime}
	if finished {
		w.end = time.Now()
		if e.EndTime != nil {
			w.end = *e.EndTime
		}
	}
	runs[e.ID] = w
	c.mu.Unlock()
	if finished {
		go c.ingest(info.EngagementID, false)
	}
}

// flush ingests what the engagement's proxy holds now, before its gateway is
// torn down with it. It drains even when the RoE now in force no longer
// captures: what was recorded under the one before is still evidence.
func (c *captureIngest) flush(engagementID int64) {
	if c != nil {
		c.ingest(engagementID, true)
	}
}

func (c *captureIngest) ingest(engagementID int64, always bool) {
	if c.wait != nil {
		defer c.wait()
	}
	c.mu.Lock()
	if c.busy == nil {
		c.busy = map[int64]*sync.Mutex{}
	}
	lock := c.busy[engagementID]
	if lock == nil {
		lock = &sync.Mutex{}
		c.busy[engagementID] = lock
	}
	c.mu.Unlock()
	lock.Lock()
	defer lock.Unlock()
	defer c.prune(engagementID)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scope, captures, err := c.scope(ctx, engagementID)
	if err != nil {
		c.log.Warn("Could not read the engagement to ingest its captured HTTP", zap.Int64("engagement_id", engagementID), zap.Error(err))
		return
	}
	if !captures && !always {
		return
	}
	for range ingestMaxBatches {
		batch, err := c.drain(ctx, engagementID, ingestBatch)
		for _, ex := range batch {
			c.record(ctx, engagementID, scope, ex)
		}
		if err != nil {
			// A gateway that never captured has no spool to drain.
			level := zap.WarnLevel
			if !captures {
				level = zap.DebugLevel
			}
			c.log.Log(level, "Could not drain the engagement's captured HTTP", zap.Int64("engagement_id", engagementID), zap.Error(err))
			return
		}
		if len(batch) < ingestBatch {
			return
		}
	}
}

// record stores and indexes one exchange, unless it is outside the scope.
func (c *captureIngest) record(ctx context.Context, engagementID int64, scope capture.Scope, ex capture.Exchange) {
	if !scope.Allows(ex.Host) {
		c.log.Info("Dropped a captured exchange outside the engagement's scope",
			zap.Int64("engagement_id", engagementID), zap.String("host", ex.Host))
		return
	}
	logFail := func(what string, err error) {
		c.log.Warn("Could not record a captured exchange: "+what,
			zap.Int64("engagement_id", engagementID), zap.String("capture_id", ex.ID), zap.Error(err))
	}
	doc := exchangeDocument{
		CaptureID: ex.ID, StartedAt: ex.StartedAt, DurationMS: ex.DurationMS, Host: ex.Host, Protocol: ex.Protocol, ConnID: ex.ConnID,
		Method: ex.Method, URL: ex.URL, Status: ex.Status, TLS: ex.TLS, Tunnelled: ex.Tunnelled, Bytes: ex.Bytes, Error: ex.Error,
	}
	var path string
	if u, err := url.Parse(ex.URL); err == nil {
		path = u.EscapedPath()
	}
	if !ex.Tunnelled {
		doc.GRPC = grpcwire.ReadCall(path,
			grpcwire.Message{Headers: ex.RequestHeaders, Body: ex.RequestBody, Truncated: ex.RequestTruncated, Trailers: ex.RequestTrailers},
			grpcwire.Message{Headers: ex.ResponseHeaders, Body: ex.ResponseBody, Truncated: ex.ResponseTruncated, Trailers: ex.ResponseTrailers})
	}
	var bodies []pgdb.EvidenceBlob
	message := func(h http.Header, body []byte, truncated bool, trailers http.Header) (*exchangeMessage, error) {
		if h == nil && body == nil && trailers == nil {
			return nil, nil
		}
		m := &exchangeMessage{Headers: capture.MaskCredentials(h), BodyBytes: len(body), Truncated: truncated}
		if trailers != nil {
			m.Trailers = capture.MaskCredentials(trailers)
		}
		if utf8.Valid(body) {
			m.Body = string(body)
			return m, nil
		}
		ref, err := c.store.PutBlob(body, evidence.MediaOctetStream)
		if err != nil {
			return nil, err
		}
		m.BodySHA256 = ref.SHA256
		bodies = append(bodies, blobOf(ref))
		return m, nil
	}
	var err error
	if doc.Request, err = message(ex.RequestHeaders, ex.RequestBody, ex.RequestTruncated, ex.RequestTrailers); err != nil {
		logFail("the request body", err)
		return
	}
	if doc.Response, err = message(ex.ResponseHeaders, ex.ResponseBody, ex.ResponseTruncated, ex.ResponseTrailers); err != nil {
		logFail("the response body", err)
		return
	}
	data, err := json.Marshal(doc)
	if err != nil {
		logFail("the document", err)
		return
	}
	ref, err := c.store.PutBlob(data, exchangeMediaType)
	if err != nil || ref.SHA256 == "" {
		logFail("the document", err)
		return
	}
	in := pgdb.RecordHTTPExchangeInput{Document: blobOf(ref), Bodies: bodies}
	in.EngagementID, in.CaptureID, in.Protocol, in.Method, in.Host, in.Path = engagementID, ex.ID, ex.Protocol, ex.Method, ex.Host, path
	in.StartedAt, in.DurationMS, in.Tunnelled, in.Error = ex.StartedAt, int(ex.DurationMS), ex.Tunnelled, ex.Error
	in.EvidenceSHA256, in.ConnID = ref.SHA256, ex.ConnID
	if ex.Status != 0 {
		in.Status = &ex.Status
	}
	if doc.GRPC != nil {
		in.GRPCStatus = doc.GRPC.Status
	}
	in.ExecutionID, in.ExecutionMatch = c.attribute(engagementID, ex.StartedAt)
	if _, err := c.index.Record(ctx, in); err != nil {
		logFail("the index", err)
	}
}

// attribute names the tool call whose window held at: the only one, or,
// when several did, the one that started last.
func (c *captureIngest) attribute(engagementID int64, at time.Time) (string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	best, hits := "", 0
	var bestStart time.Time
	for id, w := range c.windows[engagementID] {
		if at.Before(w.start) || (!w.end.IsZero() && at.After(w.end)) {
			continue
		}
		hits++
		if best == "" || w.start.After(bestStart) || (w.start.Equal(bestStart) && id > best) {
			best, bestStart = id, w.start
		}
	}
	switch hits {
	case 0:
		return "", pgdb.ExecutionMatchNone
	case 1:
		return best, pgdb.ExecutionMatchSole
	}
	return best, pgdb.ExecutionMatchOverlap
}

// prune forgets calls that ended long enough ago.
func (c *captureIngest) prune(engagementID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, w := range c.windows[engagementID] {
		if !w.end.IsZero() && time.Since(w.end) > windowKeep {
			delete(c.windows[engagementID], id)
		}
	}
}

// engagementCapture reads an engagement's scope, bound as its sessions bind
// it, as its gateway would allow it without the operator's hosts, and
// whether its RoE in force captures HTTP.
func engagementCapture(engagements *pgdb.Engagements) func(ctx context.Context, engagementID int64) (capture.Scope, bool, error) {
	return func(ctx context.Context, engagementID int64) (capture.Scope, bool, error) {
		e, err := engagements.Get(ctx, engagementID)
		if err != nil {
			return capture.Scope{}, false, err
		}
		st := e.BindState()
		bound, err := sandbox.BindEngagement(ctx, e.ID, e.TargetIDString(), e.Target, e.Scope, st)
		if err != nil {
			return capture.Scope{}, false, err
		}
		scope, _ := sandbox.ScopeFromContext(bound)
		policy := sandbox.EgressPolicyFor(scope, e.Target, nil)
		allowed, err := capture.ParseScope(strings.Join(policy.CIDRs, ","), strings.Join(policy.Hosts, ","))
		return allowed, st.RoE.HTTPCapture, err
	}
}

func blobOf(ref evidence.Ref) pgdb.EvidenceBlob {
	return pgdb.EvidenceBlob{SHA256: ref.SHA256, Bytes: ref.Bytes, MediaType: ref.MediaType, Truncated: ref.Truncated, Redacted: ref.Redacted}
}

// exchangeDocument is an exchange as it is kept in evidence. A body that is
// not text is a blob of its own, named by its digest.
type exchangeDocument struct {
	CaptureID  string              `json:"capture_id"`
	StartedAt  time.Time           `json:"started_at"`
	DurationMS int64               `json:"duration_ms"`
	Host       string              `json:"host"`
	Protocol   string              `json:"protocol,omitempty"`
	ConnID     string              `json:"conn_id,omitempty"`
	Method     string              `json:"method,omitempty"`
	URL        string              `json:"url,omitempty"`
	Status     int                 `json:"status,omitempty"`
	Request    *exchangeMessage    `json:"request,omitempty"`
	Response   *exchangeMessage    `json:"response,omitempty"`
	GRPC       *grpcwire.Call      `json:"grpc,omitempty"`
	TLS        *capture.TLSSummary `json:"tls,omitempty"`
	Tunnelled  bool                `json:"tunnelled,omitempty"`
	Bytes      int64               `json:"bytes,omitempty"`
	Error      string              `json:"error,omitempty"`
}

type exchangeMessage struct {
	Headers    http.Header `json:"headers,omitempty"`
	Body       string      `json:"body,omitempty"`
	BodySHA256 string      `json:"body_sha256,omitempty"`
	BodyBytes  int         `json:"body_bytes"`
	Truncated  bool        `json:"truncated,omitempty"`
	Trailers   http.Header `json:"trailers,omitempty"`
}
