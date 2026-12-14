package h2engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"

	"tester-harness/internal/h2transport"
)

// Smuggle probes an HTTP/2 front-end for a downgrade/desync weakness by sending
// a well-formed control request and a technique-specific probe that carries the
// kind of malformed header a naive h2->h1 downgrade mis-translates, then
// comparing the two responses. It is detection only and self-contained: both
// requests are the caller's own, so nothing another client sends is affected.
// The collateral-capable active variant is deliberately not implemented here.
const (
	maxSmugglePath = 2 << 10

	// A probe whose response is this much slower than the control (and past the
	// floor) suggests the back-end blocked waiting for a smuggled remainder.
	smuggleLatencyFactor  = 3.0
	smuggleLatencyFloorMS = 1000.0
)

// SmuggleTechnique selects how the probe request is malformed.
type SmuggleTechnique string

const (
	TechCRLFInjection SmuggleTechnique = "h2-crlf-injection"
	TechTECLConflict  SmuggleTechnique = "te-cl-conflict"
	TechPseudoAbuse   SmuggleTechnique = "h2-pseudo-abuse"
)

func knownSmuggleTechnique(t SmuggleTechnique) bool {
	switch t {
	case TechCRLFInjection, TechTECLConflict, TechPseudoAbuse:
		return true
	}
	return false
}

// SmuggleRequest describes one detection probe.
type SmuggleRequest struct {
	Target    string
	Technique SmuggleTechnique
	Path      string
	Timeout   time.Duration
	Plaintext bool
	TLSConfig *tls.Config
	Proxy     h2transport.ProxyFunc
}

// SmuggleExchange is one request/response the probe made.
type SmuggleExchange struct {
	Label     string  `json:"label"`
	Status    int     `json:"status,omitempty"`
	BodyLen   int     `json:"body_len"`
	LatencyMS float64 `json:"latency_ms"`
	Error     string  `json:"error,omitempty"`
}

// SmuggleResult reports the control/probe differential and a verdict.
type SmuggleResult struct {
	Target         string            `json:"target"`
	Protocol       string            `json:"protocol"`
	Technique      string            `json:"technique"`
	Exchanges      []SmuggleExchange `json:"exchanges,omitempty"`
	StatusDelta    bool              `json:"status_delta,omitempty"`
	LatencyDeltaMS float64           `json:"latency_delta_ms,omitempty"`
	Verdict        string            `json:"verdict"`
	Error          string            `json:"error,omitempty"`
	Notes          string            `json:"notes,omitempty"`
}

// ValidateSmuggle checks and normalizes a probe request.
func ValidateSmuggle(req *SmuggleRequest) error {
	if _, err := targetAuthority(req.Target); err != nil {
		return err
	}
	if !knownSmuggleTechnique(req.Technique) {
		return fmt.Errorf("unknown smuggle technique %q", req.Technique)
	}
	if req.Path == "" {
		req.Path = "/"
	}
	if !strings.HasPrefix(req.Path, "/") || len(req.Path) > maxSmugglePath {
		return fmt.Errorf("path must be an origin-form path of at most %d bytes", maxSmugglePath)
	}
	if req.Timeout <= 0 {
		req.Timeout = defaultTimeout
	}
	req.Timeout = min(req.Timeout, MaxTimeout)
	return nil
}

// Smuggle runs one detection probe. Transport/protocol failures land in the
// result's Error; the error return is reserved for invalid input.
func Smuggle(ctx context.Context, req SmuggleRequest) (SmuggleResult, error) {
	return smuggle(ctx, req, nil)
}

func smuggle(ctx context.Context, req SmuggleRequest, dialer func(context.Context, string, string) (net.Conn, error)) (SmuggleResult, error) {
	if err := ValidateSmuggle(&req); err != nil {
		return SmuggleResult{Target: req.Target, Technique: string(req.Technique)}, err
	}
	res := SmuggleResult{Target: req.Target, Technique: string(req.Technique), Protocol: "h2"}
	if req.Plaintext {
		res.Protocol = "h2c"
	}
	callCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	client, cleanup, err := dialAndHandshake(callCtx, req.Target, req.Plaintext, req.TLSConfig, req.Proxy, dialer, "")
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	defer cleanup()

	const controlID, probeID uint32 = 1, 3
	for _, id := range []uint32{controlID, probeID} {
		client.streams[id] = &streamState{result: StreamResult{Index: len(client.order) + 1},
			sendWindow: int64(client.peerInitialWindow), recvWindow: 65535}
		client.order = append(client.order, id)
	}

	start := time.Now()
	latency := map[uint32]float64{}
	if err := client.writeHeaderBlock(controlID, smuggleControlFields(req), true); err != nil {
		res.Error = err.Error()
		return res, nil
	}
	client.streams[controlID].requestStarted, client.streams[controlID].requestEnded = true, true
	if err := client.writeHeaderBlock(probeID, smuggleProbeFields(req), true); err != nil {
		res.Error = err.Error()
		return res, nil
	}
	client.streams[probeID].requestStarted, client.streams[probeID].requestEnded = true, true

	for !client.allDone() {
		if err := client.readAndHandle(callCtx); err != nil {
			client.failActive(err.Error())
			break
		}
		for _, id := range client.order {
			if client.streams[id].done && latency[id] == 0 {
				latency[id] = float64(time.Since(start).Microseconds()) / 1000
			}
		}
	}
	finished := client.finish(Result{})
	for i, id := range client.order {
		sr := finished.Streams[i]
		label := "control"
		if id == probeID {
			label = "probe"
		}
		res.Exchanges = append(res.Exchanges, SmuggleExchange{
			Label: label, Status: sr.Status, BodyLen: len(sr.BodyBase64), LatencyMS: latency[id], Error: sr.Error,
		})
	}
	classifySmuggle(&res)
	return res, nil
}

// classifySmuggle sets the verdict from the control/probe differential. It is
// pure so the thresholds can be tested without real timing.
func classifySmuggle(res *SmuggleResult) {
	if len(res.Exchanges) != 2 {
		res.Verdict, res.Notes = "inconclusive", "the probe did not complete two exchanges"
		return
	}
	control, probe := res.Exchanges[0], res.Exchanges[1]
	res.StatusDelta = control.Error == "" && probe.Error == "" && control.Status != probe.Status
	res.LatencyDeltaMS = probe.LatencyMS - control.LatencyMS
	switch {
	case control.Error != "":
		res.Verdict = "inconclusive"
		res.Notes = "the control request did not establish a baseline: " + control.Error
	case probe.Error != "":
		// The stack rejected the malformed probe (RST / connection error): it
		// did not desync — it defended.
		res.Verdict = "none"
		res.Notes = "the target rejected the malformed probe (" + probe.Error + ")"
	case res.StatusDelta:
		res.Verdict = "desync-suspected"
		res.Notes = fmt.Sprintf("the probe changed the response status (control %d, probe %d)", control.Status, probe.Status)
	case control.LatencyMS > 0 && probe.LatencyMS >= control.LatencyMS*smuggleLatencyFactor && probe.LatencyMS >= smuggleLatencyFloorMS:
		res.Verdict = "desync-suspected"
		res.Notes = fmt.Sprintf("the probe response was %.0fms slower than the control, suggesting the back-end blocked", res.LatencyDeltaMS)
	default:
		res.Verdict = "none"
	}
}

func smuggleControlFields(req SmuggleRequest) []hpack.HeaderField {
	scheme := "https"
	if req.Plaintext {
		scheme = "http"
	}
	return []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: req.Target},
		{Name: ":path", Value: req.Path},
	}
}

// smuggleProbeFields builds the technique-specific malformed request. The raw
// fields are emitted directly through HPACK, bypassing the well-formed request
// path's validation — that is the capability this tool exists to exercise.
func smuggleProbeFields(req SmuggleRequest) []hpack.HeaderField {
	fields := smuggleControlFields(req)
	switch req.Technique {
	case TechCRLFInjection:
		// A header value bearing CRLF + a smuggled request line: a naive
		// h2->h1 downgrade re-materializes it as a second request downstream.
		fields = append(fields, hpack.HeaderField{
			Name: "x-desync-probe", Value: "1\r\nGET /h2-desync-probe HTTP/1.1\r\nx-ignore: 1",
		})
	case TechTECLConflict:
		// Conflicting framing headers (both forbidden on the well-formed path).
		fields = append(fields,
			hpack.HeaderField{Name: "content-length", Value: "0"},
			hpack.HeaderField{Name: "transfer-encoding", Value: "chunked"},
		)
	case TechPseudoAbuse:
		// A :path carrying an embedded newline + request line.
		fields[3] = hpack.HeaderField{Name: ":path", Value: req.Path + " HTTP/1.1\r\nx-desync: 1"}
	}
	return fields
}
