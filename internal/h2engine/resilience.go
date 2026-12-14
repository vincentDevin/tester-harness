package h2engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"tester-harness/internal/h2transport"
)

// Resilience probes are bounded, defensive HTTP/2 resource-exhaustion checks:
// they model a real abuse class only far enough to observe whether the target
// enforces the matching control, then stop. They never attempt a takedown —
// every class has a hard count/byte ceiling, a deadline, and stops the instant
// the server signals a limit (GOAWAY, RST_STREAM, an error status, or close).
const (
	// MaxResilienceCount caps the primary intensity dimension for every class
	// (streams for rapid-reset, frames for the CONTINUATION flood). It is the
	// hard upper bound even if a caller asks for more.
	MaxResilienceCount     = 512
	defaultResilienceCount = 100

	// MaxResilienceSentBytes caps the header bytes a probe will put on the wire.
	MaxResilienceSentBytes = 256 << 10

	continuationFragment  = 512     // small fragments so a flood is many frames
	hpackBloatField       = 4 << 10 // one oversized header value
	resiliencePollWindow  = 3 * time.Millisecond
	resilienceReactWindow = 750 * time.Millisecond
)

// ResilienceClass selects which bounded abuse class a probe runs.
type ResilienceClass string

const (
	ClassRapidReset        ResilienceClass = "rapid-reset"
	ClassContinuationFlood ResilienceClass = "continuation-flood"
	ClassHPACKAbuse        ResilienceClass = "hpack-abuse"
)

func knownResilienceClass(c ResilienceClass) bool {
	switch c {
	case ClassRapidReset, ClassContinuationFlood, ClassHPACKAbuse:
		return true
	}
	return false
}

// ResilienceRequest describes one bounded resilience probe.
type ResilienceRequest struct {
	Target    string
	Class     ResilienceClass
	Count     int // intensity (streams or frames); clamped to [1, MaxResilienceCount]
	Timeout   time.Duration
	Plaintext bool
	TLSConfig *tls.Config
	Proxy     h2transport.ProxyFunc
}

// ResilienceResult reports what the probe sent and how the server defended.
type ResilienceResult struct {
	Target          string  `json:"target"`
	Protocol        string  `json:"protocol"`
	Class           string  `json:"class"`
	Attempted       int     `json:"attempted"`
	Completed       int     `json:"completed"`
	BytesSent       int     `json:"bytes_sent,omitempty"`
	ServerSignal    string  `json:"server_signal"`
	SignalDetail    string  `json:"server_signal_detail,omitempty"`
	EnhanceYourCalm bool    `json:"enhance_your_calm,omitempty"`
	LimitObservedAt int     `json:"limit_observed_at,omitempty"`
	Enforced        bool    `json:"enforced"`
	Verdict         string  `json:"verdict"`
	ElapsedMS       float64 `json:"elapsed_ms"`
	Error           string  `json:"error,omitempty"`
	Notes           string  `json:"notes,omitempty"`
}

// ValidateResilience checks and normalizes a probe request. It clamps Count and
// the timeout to the hard ceilings rather than rejecting, so a caller cannot
// exceed the bounds even by passing a larger value.
func ValidateResilience(req *ResilienceRequest) error {
	if _, err := targetAuthority(req.Target); err != nil {
		return err
	}
	if !knownResilienceClass(req.Class) {
		return fmt.Errorf("unknown resilience class %q", req.Class)
	}
	if req.Count <= 0 {
		req.Count = defaultResilienceCount
	}
	req.Count = min(req.Count, MaxResilienceCount)
	if req.Timeout <= 0 {
		req.Timeout = defaultTimeout
	}
	req.Timeout = min(req.Timeout, MaxTimeout)
	return nil
}

// Resilience runs one bounded probe and reports the server's defensive response.
// Transport/protocol failures are stored in the result's Error; the error return
// is reserved for invalid input.
func Resilience(ctx context.Context, req ResilienceRequest) (ResilienceResult, error) {
	return resilience(ctx, req, nil)
}

func resilience(ctx context.Context, req ResilienceRequest, dialer func(context.Context, string, string) (net.Conn, error)) (ResilienceResult, error) {
	if err := ValidateResilience(&req); err != nil {
		return ResilienceResult{Target: req.Target, Class: string(req.Class)}, err
	}
	res := ResilienceResult{Target: req.Target, Class: string(req.Class), Protocol: "h2", ServerSignal: "none"}
	if req.Plaintext {
		res.Protocol = "h2c"
	}
	start := time.Now()
	defer func() { res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000 }()

	callCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	deadline, _ := callCtx.Deadline()
	client, cleanup, err := dialAndHandshake(callCtx, req.Target, req.Plaintext, req.TLSConfig, req.Proxy, dialer, "")
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	defer cleanup()

	switch req.Class {
	case ClassRapidReset:
		client.runRapidReset(req, deadline, &res)
	case ClassContinuationFlood:
		client.runContinuationFlood(req, deadline, &res)
	case ClassHPACKAbuse:
		client.runHPACKAbuse(req, deadline, &res)
	}
	finishResilience(&res)
	return res, nil
}

func finishResilience(res *ResilienceResult) {
	switch {
	case res.Error != "":
		if res.Verdict == "" {
			res.Verdict = "probe did not complete: " + res.Error
		}
	case res.Enforced:
		res.Verdict = fmt.Sprintf("server enforced a limit (%s%s) after %d", res.ServerSignal,
			signalSuffix(res.SignalDetail), res.LimitObservedAt)
	default:
		res.Verdict = fmt.Sprintf("no limit enforced within the bounded budget of %d; review whether the control is enabled", res.Attempted)
	}
}

func signalSuffix(detail string) string {
	if detail == "" {
		return ""
	}
	return " " + detail
}

// runRapidReset opens a stream and immediately resets it, repeatedly, observing
// whether the server caps concurrent/abandoned streams (CVE-2023-44487).
func (c *clientConn) runRapidReset(req ResilienceRequest, deadline time.Time, res *ResilienceResult) {
	fields := resilienceRequestFields(req.Target, req.Plaintext)
	for i := 0; i < req.Count; i++ {
		id := uint32(2*i + 1)
		res.Attempted = i + 1
		if err := c.writeHeaderBlock(id, fields, true); err != nil {
			recordWriteStop(res, i+1, err)
			return
		}
		if err := c.framer.WriteRSTStream(id, http2.ErrCodeCancel); err != nil {
			recordWriteStop(res, i+1, err)
			return
		}
		res.Completed = i + 1
		res.BytesSent += c.headerBlock.Len()
		// A per-stream success is expected here — rapid-reset's point is to
		// open and cancel many streams — so only a real defensive signal stops
		// the burst early; a benign response is consumed and the burst goes on.
		if c.pollDefense(res, i+1, deadline, false) {
			return
		}
	}
	c.awaitTrailingDefense(res, res.Completed, deadline)
}

// runContinuationFlood sends one HEADERS frame without END_HEADERS followed by
// CONTINUATION frames that never terminate, up to the bounded frame/byte caps,
// observing whether the server limits CONTINUATION (CVE-2024-27316 class).
func (c *clientConn) runContinuationFlood(req ResilienceRequest, deadline time.Time, res *ResilienceResult) {
	const id uint32 = 1
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range resilienceRequestFields(req.Target, req.Plaintext) {
		_ = enc.WriteField(f)
	}
	filler := strings.Repeat("a", 48)
	want := min(req.Count*continuationFragment, MaxResilienceSentBytes)
	for i := 0; buf.Len() < want; i++ {
		_ = enc.WriteField(hpack.HeaderField{Name: fmt.Sprintf("x-fill-%d", i), Value: filler})
	}
	block := buf.Bytes()
	first := true
	frames := 0
	for off := 0; off < len(block) && frames < req.Count; frames++ {
		n := len(block) - off
		if n > continuationFragment {
			n = continuationFragment
		}
		var err error
		if first {
			err = c.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[off : off+n], EndStream: false, EndHeaders: false})
			first = false
		} else {
			err = c.framer.WriteContinuation(id, false, block[off:off+n])
		}
		res.Attempted = frames + 1
		if err != nil {
			recordWriteStop(res, frames+1, err)
			return
		}
		res.Completed = frames + 1
		res.BytesSent += n
		off += n
		if c.pollDefense(res, frames+1, deadline, true) {
			return
		}
	}
	c.awaitTrailingDefense(res, res.Completed, deadline)
}

// runHPACKAbuse sends one request whose decoded header list is large, with a
// bounded number of sent bytes, observing whether the server enforces
// SETTINGS_MAX_HEADER_LIST_SIZE (rejects with RST / an error status / GOAWAY).
func (c *clientConn) runHPACKAbuse(req ResilienceRequest, deadline time.Time, res *ResilienceResult) {
	const id uint32 = 1
	fields := resilienceRequestFields(req.Target, req.Plaintext)
	big := strings.Repeat("A", hpackBloatField)
	sent := 0
	for i := 0; i < req.Count && sent+hpackBloatField <= MaxResilienceSentBytes; i++ {
		fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x-bloat-%d", i), Value: big})
		sent += hpackBloatField
	}
	if err := c.writeHeaderBlock(id, fields, true); err != nil {
		recordWriteStop(res, 1, err)
		return
	}
	res.Attempted, res.Completed = 1, 1
	res.BytesSent = c.headerBlock.Len()
	c.awaitTrailingDefense(res, 1, deadline)
}

// awaitTrailingDefense polls for a short window for a delayed defensive reaction
// (a GOAWAY or an error response) after the last frame was sent.
func (c *clientConn) awaitTrailingDefense(res *ResilienceResult, at int, deadline time.Time) {
	until := time.Now().Add(resilienceReactWindow)
	if !deadline.IsZero() && deadline.Before(until) {
		until = deadline
	}
	for time.Now().Before(until) {
		if c.pollDefense(res, at, deadline, true) {
			return
		}
	}
}

// pollDefense reads briefly for a server reaction, handling benign control
// frames. It returns true when the probe should stop: a defensive signal
// (GOAWAY, RST_STREAM, error status, or connection close), recorded into res,
// or — when benignStops is set — a benign completed response (the server
// accepted the probe without defending). rapid-reset passes benignStops=false,
// because a per-stream success is expected and the burst must run to its bound.
func (c *clientConn) pollDefense(res *ResilienceResult, at int, deadline time.Time, benignStops bool) (stop bool) {
	_ = c.conn.SetReadDeadline(time.Now().Add(resiliencePollWindow))
	defer func() { _ = c.conn.SetReadDeadline(deadline) }()
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return false
			}
			flagDefense(res, at, "connection-closed", strings.TrimSpace(err.Error()), false)
			return true
		}
		switch f := frame.(type) {
		case *http2.GoAwayFrame:
			flagDefense(res, at, "goaway", f.ErrCode.String(), f.ErrCode == http2.ErrCodeEnhanceYourCalm)
			return true
		case *http2.RSTStreamFrame:
			flagDefense(res, at, "rst-stream", f.ErrCode.String(), f.ErrCode == http2.ErrCodeEnhanceYourCalm)
			return true
		case *http2.MetaHeadersFrame:
			status := 0
			for _, hf := range f.Fields {
				if hf.Name == ":status" {
					status, _ = strconv.Atoi(hf.Value)
				}
			}
			if status >= 400 {
				flagDefense(res, at, "error-status", strconv.Itoa(status), status == 429 || status == 431)
				return true
			}
			// A success response means the server accepted the probe without
			// defending. For a single-exchange class that ends the probe; for
			// rapid-reset (benignStops=false) it is expected per stream, so
			// consume it and keep reading.
			if benignStops {
				return true
			}
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = c.applySettings(f)
				_ = c.framer.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = c.framer.WritePing(true, f.Data)
			}
		case *http2.WindowUpdateFrame:
			_ = c.applyWindowUpdate(f)
		}
	}
}

func flagDefense(res *ResilienceResult, at int, signal, detail string, enhance bool) {
	if res.Enforced {
		return
	}
	res.Enforced = true
	res.ServerSignal = signal
	res.SignalDetail = detail
	res.EnhanceYourCalm = enhance
	res.LimitObservedAt = at
}

func recordWriteStop(res *ResilienceResult, at int, err error) {
	// A write failure after we have started is itself a defensive reaction
	// (the server closed the connection); record it as such.
	flagDefense(res, at, "connection-closed", strings.TrimSpace(err.Error()), false)
}

func resilienceRequestFields(target string, plaintext bool) []hpack.HeaderField {
	scheme := "https"
	if plaintext {
		scheme = "http"
	}
	return []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: target},
		{Name: ":path", Value: "/"},
	}
}
