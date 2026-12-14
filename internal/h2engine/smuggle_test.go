package h2engine

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func respHeaders(t *testing.T, f *http2.Framer, streamID uint32, status string) error {
	t.Helper()
	block, err := encodeFields([]hpack.HeaderField{{Name: ":status", Value: status}})
	if err != nil {
		return err
	}
	return f.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: block, EndHeaders: true, EndStream: true})
}

func TestSmuggleStatusDifferentialIsSuspected(t *testing.T) {
	input := serverScript(t, func(f *http2.Framer) error {
		if err := respHeaders(t, f, 1, "200"); err != nil {
			return err
		}
		return respHeaders(t, f, 3, "400")
	})
	wire := &frameConn{input: bytes.NewReader(input)}
	res, err := smuggle(context.Background(), SmuggleRequest{
		Target: probeTarget, Technique: TechCRLFInjection, Plaintext: true, Timeout: 2 * time.Second,
	}, dialTo(wire))
	if err != nil || res.Error != "" {
		t.Fatalf("smuggle = %+v, %v", res, err)
	}
	if res.Verdict != "desync-suspected" || !res.StatusDelta || len(res.Exchanges) != 2 {
		t.Fatalf("want suspected status delta, got %+v", res)
	}
	if res.Exchanges[0].Status != 200 || res.Exchanges[1].Status != 400 {
		t.Fatalf("exchanges = %+v", res.Exchanges)
	}
	// the probe put a CRLF-bearing header on the wire
	if !sawFrames(t, wire.output.Bytes(), func(f http2.Frame) bool {
		h, ok := f.(*http2.HeadersFrame)
		return ok && h.StreamID == 3
	}) {
		t.Fatal("probe HEADERS on stream 3 not emitted")
	}
}

func TestSmuggleSameStatusIsNone(t *testing.T) {
	input := serverScript(t, func(f *http2.Framer) error {
		if err := respHeaders(t, f, 1, "200"); err != nil {
			return err
		}
		return respHeaders(t, f, 3, "200")
	})
	res, err := smuggle(context.Background(), SmuggleRequest{
		Target: probeTarget, Technique: TechPseudoAbuse, Plaintext: true, Timeout: 2 * time.Second,
	}, dialTo(&frameConn{input: bytes.NewReader(input)}))
	if err != nil || res.Verdict != "none" || res.StatusDelta {
		t.Fatalf("want none, got %+v (%v)", res, err)
	}
}

func TestSmuggleRejectedProbeIsNone(t *testing.T) {
	input := serverScript(t, func(f *http2.Framer) error {
		if err := respHeaders(t, f, 1, "200"); err != nil {
			return err
		}
		return f.WriteRSTStream(3, http2.ErrCodeProtocol)
	})
	res, err := smuggle(context.Background(), SmuggleRequest{
		Target: probeTarget, Technique: TechTECLConflict, Plaintext: true, Timeout: 2 * time.Second,
	}, dialTo(&frameConn{input: bytes.NewReader(input)}))
	if err != nil || res.Verdict != "none" || res.Exchanges[1].Error == "" {
		t.Fatalf("want none with a rejected probe, got %+v (%v)", res, err)
	}
	if !strings.Contains(res.Notes, "rejected the malformed probe") {
		t.Fatalf("notes = %q", res.Notes)
	}
}

func TestSmuggleDialFailure(t *testing.T) {
	res, err := smuggle(context.Background(), SmuggleRequest{Target: probeTarget, Technique: TechCRLFInjection, Plaintext: true},
		func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dial denied") })
	if err != nil || !strings.Contains(res.Error, "dial denied") {
		t.Fatalf("dial failure result = %+v, %v", res, err)
	}
}

func TestClassifySmuggle(t *testing.T) {
	for name, tc := range map[string]struct {
		exchanges []SmuggleExchange
		want      string
	}{
		"latency blocked": {[]SmuggleExchange{{Label: "control", Status: 200, LatencyMS: 10}, {Label: "probe", Status: 200, LatencyMS: 5000}}, "desync-suspected"},
		"control failed":  {[]SmuggleExchange{{Label: "control", Error: "boom"}, {Label: "probe", Status: 200}}, "inconclusive"},
		"too few":         {[]SmuggleExchange{{Label: "control"}}, "inconclusive"},
		"same status":     {[]SmuggleExchange{{Status: 200, LatencyMS: 10}, {Status: 200, LatencyMS: 12}}, "none"},
		"small latency":   {[]SmuggleExchange{{Status: 200, LatencyMS: 100}, {Status: 200, LatencyMS: 150}}, "none"},
	} {
		t.Run(name, func(t *testing.T) {
			res := &SmuggleResult{Exchanges: tc.exchanges}
			classifySmuggle(res)
			if res.Verdict != tc.want {
				t.Fatalf("verdict = %q (%s), want %q", res.Verdict, res.Notes, tc.want)
			}
		})
	}
}

func TestSmuggleProbeFieldsCarryInjection(t *testing.T) {
	crlf := smuggleProbeFields(SmuggleRequest{Target: probeTarget, Technique: TechCRLFInjection, Path: "/", Plaintext: true})
	if !hasFieldValueContaining(crlf, "\r\n") {
		t.Fatalf("crlf technique has no CRLF-bearing header: %+v", crlf)
	}
	tecl := smuggleProbeFields(SmuggleRequest{Target: probeTarget, Technique: TechTECLConflict, Path: "/", Plaintext: true})
	if !hasField(tecl, "content-length") || !hasField(tecl, "transfer-encoding") {
		t.Fatalf("te-cl technique missing conflicting framing headers: %+v", tecl)
	}
	pseudo := smuggleProbeFields(SmuggleRequest{Target: probeTarget, Technique: TechPseudoAbuse, Path: "/x", Plaintext: true})
	if pseudo[3].Name != ":path" || !strings.Contains(pseudo[3].Value, "\r\n") {
		t.Fatalf("pseudo technique did not inject into :path: %+v", pseudo)
	}
}

func TestValidateSmuggle(t *testing.T) {
	if _, err := Smuggle(context.Background(), SmuggleRequest{Target: probeTarget, Technique: "nope", Plaintext: true}); err == nil {
		t.Fatal("unknown technique should error")
	}
	if _, err := Smuggle(context.Background(), SmuggleRequest{Target: "bad target", Technique: TechCRLFInjection}); err == nil {
		t.Fatal("bad target should error")
	}
	req := SmuggleRequest{Target: probeTarget, Technique: TechCRLFInjection, Path: "", Timeout: 0}
	if err := ValidateSmuggle(&req); err != nil || req.Path != "/" || req.Timeout != defaultTimeout {
		t.Fatalf("defaults = %+v, %v", req, err)
	}
	req = SmuggleRequest{Target: probeTarget, Technique: TechCRLFInjection, Path: "no-slash"}
	if err := ValidateSmuggle(&req); err == nil {
		t.Fatal("a path without a leading slash should error")
	}
	req = SmuggleRequest{Target: probeTarget, Technique: TechCRLFInjection, Timeout: time.Hour}
	if err := ValidateSmuggle(&req); err != nil || req.Timeout != MaxTimeout {
		t.Fatalf("timeout clamp = %+v, %v", req, err)
	}
}

func hasField(fields []hpack.HeaderField, name string) bool {
	for _, f := range fields {
		if f.Name == name {
			return true
		}
	}
	return false
}

func hasFieldValueContaining(fields []hpack.HeaderField, sub string) bool {
	for _, f := range fields {
		if strings.Contains(f.Value, sub) {
			return true
		}
	}
	return false
}
