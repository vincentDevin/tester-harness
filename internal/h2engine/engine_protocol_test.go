package h2engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type frameConn struct {
	input       *bytes.Reader
	output      bytes.Buffer
	writeErr    error
	failAt      int
	written     int
	deadlineErr error
}

func (c *frameConn) Read(p []byte) (int, error) { return c.input.Read(p) }
func (c *frameConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.failAt > 0 && c.written >= c.failAt {
		return 0, io.ErrClosedPipe
	}
	n, err := c.output.Write(p)
	c.written += n
	return n, err
}
func (*frameConn) Close() error                     { return nil }
func (*frameConn) LocalAddr() net.Addr              { return testAddr("local") }
func (*frameConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *frameConn) SetDeadline(time.Time) error    { return c.deadlineErr }
func (*frameConn) SetReadDeadline(time.Time) error  { return nil }
func (*frameConn) SetWriteDeadline(time.Time) error { return nil }

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

func newFrameClient(t *testing.T, input []byte) (*clientConn, *frameConn) {
	t.Helper()
	conn := &frameConn{input: bytes.NewReader(input)}
	c := &clientConn{conn: conn, streams: make(map[uint32]*streamState),
		connSendWindow: 65535, connRecvWindow: 65535, peerInitialWindow: 65535,
		peerMaxFrameSize: 16384, peerMaxStreams: ^uint32(0)}
	c.framer = http2.NewFramer(conn, conn)
	c.framer.SetMaxReadFrameSize(MaxFrameBytes)
	decoder := hpack.NewDecoder(4096, nil)
	decoder.SetAllowedMaxDynamicTableSize(4096)
	decoder.SetMaxStringLength(MaxHeaderListBytes)
	c.framer.ReadMetaHeaders = decoder
	c.framer.MaxHeaderListSize = MaxHeaderListBytes
	c.encoder = hpack.NewEncoder(&c.headerBlock)
	c.encoder.SetMaxDynamicTableSizeLimit(4096)
	c.encoder.SetMaxDynamicTableSize(4096)
	return c, conn
}

func makeFrames(t *testing.T, write func(*http2.Framer) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := write(http2.NewFramer(&buf, nil)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPrefaceAndSettings(t *testing.T) {
	c, wire := newFrameClient(t, nil)
	if err := c.prefaceAndSettings(); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(wire.output.Bytes(), []byte(clientPreface)) {
		t.Fatal("client preface was not written")
	}
	if _, err := http2.NewFramer(nil, bytes.NewReader(wire.output.Bytes()[len(clientPreface):])).ReadFrame(); err != nil {
		t.Fatalf("settings frame was not written: %v", err)
	}

	c, _ = newFrameClient(t, nil)
	c.conn.(*frameConn).writeErr = io.ErrClosedPipe
	if err := c.prefaceAndSettings(); err == nil || !strings.Contains(err.Error(), "client preface") {
		t.Fatalf("preface write error = %v", err)
	}
	c, wire = newFrameClient(t, nil)
	wire.failAt = len(clientPreface)
	if err := c.prefaceAndSettings(); err == nil || !strings.Contains(err.Error(), "client settings") {
		t.Fatalf("settings write error = %v", err)
	}
}

func TestAwaitSettingsHandlesControlFrames(t *testing.T) {
	input := makeFrames(t, func(f *http2.Framer) error {
		if err := f.WriteSettingsAck(); err != nil {
			return err
		}
		if err := f.WritePing(false, [8]byte{1}); err != nil {
			return err
		}
		if err := f.WriteWindowUpdate(0, 10); err != nil {
			return err
		}
		return f.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 2})
	})
	c, wire := newFrameClient(t, input)
	if err := c.awaitSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.connSendWindow != 65545 || c.peerMaxStreams != 2 {
		t.Fatalf("settings state = window %d, streams %d", c.connSendWindow, c.peerMaxStreams)
	}
	if wire.output.Len() == 0 {
		t.Fatal("expected ping and settings acknowledgements")
	}

	goAway := makeFrames(t, func(f *http2.Framer) error { return f.WriteGoAway(0, http2.ErrCodeEnhanceYourCalm, nil) })
	c, _ = newFrameClient(t, goAway)
	if err := c.awaitSettings(context.Background()); err == nil || !strings.Contains(err.Error(), "GOAWAY") {
		t.Fatalf("GOAWAY error = %v", err)
	}

	priority := makeFrames(t, func(f *http2.Framer) error { return f.WritePriority(1, http2.PriorityParam{StreamDep: 0, Weight: 1}) })
	c, _ = newFrameClient(t, priority)
	if err := c.awaitSettings(context.Background()); err == nil || !strings.Contains(err.Error(), "PRIORITY") {
		t.Fatalf("unexpected frame error = %v", err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	c, _ = newFrameClient(t, priority)
	if err := c.awaitSettings(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait = %v", err)
	}
	settings := makeFrames(t, func(f *http2.Framer) error { return f.WriteSettings() })
	c, wire = newFrameClient(t, settings)
	wire.writeErr = io.ErrClosedPipe
	if err := c.awaitSettings(context.Background()); err == nil || !strings.Contains(err.Error(), "acknowledge peer settings") {
		t.Fatalf("settings ACK error = %v", err)
	}
	ping := makeFrames(t, func(f *http2.Framer) error { return f.WritePing(false, [8]byte{}) })
	c, wire = newFrameClient(t, ping)
	wire.writeErr = io.ErrClosedPipe
	if err := c.awaitSettings(context.Background()); err == nil || !strings.Contains(err.Error(), "acknowledge peer ping") {
		t.Fatalf("ping ACK error = %v", err)
	}
	window := makeFrames(t, func(f *http2.Framer) error { return f.WriteWindowUpdate(1, 1) })
	c, _ = newFrameClient(t, window)
	if err := c.awaitSettings(context.Background()); err == nil || !strings.Contains(err.Error(), "unknown stream") {
		t.Fatalf("window update error = %v", err)
	}
}

func TestApplySettingsAndWindowUpdates(t *testing.T) {
	c, _ := newFrameClient(t, nil)
	c.streams[1] = &streamState{sendWindow: 65535}
	settings := makeFrames(t, func(f *http2.Framer) error {
		return f.WriteSettings(
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 70000},
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: 32768},
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 4},
		)
	})
	f, err := http2.NewFramer(nil, bytes.NewReader(settings)).ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.applySettings(f.(*http2.SettingsFrame)); err != nil {
		t.Fatal(err)
	}
	if c.streams[1].sendWindow != 70000 || c.peerMaxFrameSize != 32768 || c.peerMaxStreams != 4 {
		t.Fatalf("settings not applied: %+v", c)
	}
	c.peerInitialWindow = 65535
	c.streams[1].sendWindow = maxWindow
	if err := c.applySettings(f.(*http2.SettingsFrame)); err == nil {
		t.Fatal("initial-window overflow was accepted")
	}

	for name, payload := range map[string]uint32{"connection overflow": uint32(maxWindow)} {
		c, _ := newFrameClient(t, nil)
		if name == "connection overflow" {
			c.connSendWindow = maxWindow
		}
		wire := makeFrames(t, func(f *http2.Framer) error { return f.WriteWindowUpdate(0, payload) })
		fr, err := http2.NewFramer(nil, bytes.NewReader(wire)).ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.applyWindowUpdate(fr.(*http2.WindowUpdateFrame)); err == nil {
			t.Errorf("%s update accepted", name)
		}
	}
	if err := c.applyWindowUpdate(&http2.WindowUpdateFrame{FrameHeader: http2.FrameHeader{StreamID: 0}}); err == nil {
		t.Fatal("zero connection update accepted")
	}

	c, _ = newFrameClient(t, nil)
	unknown := makeFrames(t, func(f *http2.Framer) error { return f.WriteWindowUpdate(3, 1) })
	fr, _ := http2.NewFramer(nil, bytes.NewReader(unknown)).ReadFrame()
	if err := c.applyWindowUpdate(fr.(*http2.WindowUpdateFrame)); err == nil {
		t.Fatal("unknown stream update accepted")
	}
	c.streams[3] = &streamState{sendWindow: maxWindow}
	if err := c.applyWindowUpdate(fr.(*http2.WindowUpdateFrame)); err == nil {
		t.Fatal("stream overflow accepted")
	}
	c.streams[3].done = true
	if err := c.applyWindowUpdate(fr.(*http2.WindowUpdateFrame)); err != nil {
		t.Fatalf("completed stream update: %v", err)
	}
}

func TestWriteRequestHeadersBodyAndTrailers(t *testing.T) {
	c, wire := newFrameClient(t, nil)
	c.streams[1] = &streamState{sendWindow: 65535}
	c.peerMaxFrameSize = 16384
	req := Request{Target: "api.example.test:443", Method: "POST", Path: "/upload", Headers: []Header{{Name: "X-Test", Value: "yes"}},
		Trailers: []Header{{Name: "X-End", Value: "done"}}, Body: []byte("payload")}
	if err := c.writeRequestHeaders(1, req, false); err != nil {
		t.Fatal(err)
	}
	if err := c.writeRequestBody(context.Background(), 1, req); err != nil {
		t.Fatal(err)
	}
	if wire.output.Len() == 0 {
		t.Fatal("request frames were not written")
	}

	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{done: true}
	if err := c.writeRequestBody(context.Background(), 1, Request{Body: []byte("ignored")}); err != nil {
		t.Fatal(err)
	}

	c, _ = newFrameClient(t, nil)
	c.peerMaxFrameSize = 16384
	large := []hpack.HeaderField{{Name: "x-test", Value: strings.Repeat("a", 50000)}}
	if err := c.writeHeaderBlock(1, large, true); err != nil {
		t.Fatal(err)
	}
	reader := http2.NewFramer(nil, bytes.NewReader(c.conn.(*frameConn).output.Bytes()))
	first, err := reader.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if first.Header().Type != http2.FrameHeaders || first.Header().Flags.Has(http2.FlagHeadersEndHeaders) {
		t.Fatalf("first frame = %+v", first.Header())
	}
	continued, err := reader.ReadFrame()
	if err != nil || continued.Header().Type != http2.FrameContinuation {
		t.Fatalf("continuation = %v, %v", continued, err)
	}

	c, _ = newFrameClient(t, nil)
	c.conn.(*frameConn).writeErr = io.ErrClosedPipe
	if err := c.writeHeaderBlock(1, []hpack.HeaderField{{Name: ":method", Value: "GET"}}, true); err == nil {
		t.Fatal("header write error was ignored")
	}
}

func TestReadAndHandleControlFrames(t *testing.T) {
	input := makeFrames(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 2}); err != nil {
			return err
		}
		if err := f.WritePing(false, [8]byte{2}); err != nil {
			return err
		}
		if err := f.WriteWindowUpdate(0, 2); err != nil {
			return err
		}
		if err := f.WriteRSTStream(1, http2.ErrCodeCancel); err != nil {
			return err
		}
		if err := f.WriteGoAway(1, http2.ErrCodeNo, nil); err != nil {
			return err
		}
		return f.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	c, wire := newFrameClient(t, input)
	c.streams[1] = &streamState{}
	c.streams[3] = &streamState{}
	for i := 0; i < 6; i++ {
		if err := c.readAndHandle(context.Background()); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
	}
	if !c.streams[1].done || !strings.Contains(c.streams[1].result.Error, "reset") {
		t.Fatalf("reset state = %+v", c.streams[1])
	}
	if !c.streams[3].done || !strings.Contains(c.streams[3].result.Error, "GOAWAY") {
		t.Fatalf("GOAWAY state = %+v", c.streams[3])
	}
	if wire.output.Len() == 0 {
		t.Fatal("control frames were not acknowledged/cancelled")
	}

	c, _ = newFrameClient(t, nil)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.readAndHandle(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read = %v", err)
	}
	c, _ = newFrameClient(t, nil)
	if err := c.readAndHandle(context.Background()); err == nil || !strings.Contains(err.Error(), "read HTTP/2 frame") {
		t.Fatalf("frame read error = %v", err)
	}
	settings := makeFrames(t, func(f *http2.Framer) error { return f.WriteSettings() })
	c, wire = newFrameClient(t, settings)
	wire.writeErr = io.ErrClosedPipe
	if err := c.readAndHandle(context.Background()); err == nil || !strings.Contains(err.Error(), "acknowledge peer settings") {
		t.Fatalf("settings ACK error = %v", err)
	}
	ping := makeFrames(t, func(f *http2.Framer) error { return f.WritePing(false, [8]byte{}) })
	c, wire = newFrameClient(t, ping)
	wire.writeErr = io.ErrClosedPipe
	if err := c.readAndHandle(context.Background()); err == nil || !strings.Contains(err.Error(), "acknowledge peer ping") {
		t.Fatalf("ping ACK error = %v", err)
	}
	push := makeFrames(t, func(f *http2.Framer) error {
		return f.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	c, wire = newFrameClient(t, push)
	wire.writeErr = io.ErrClosedPipe
	if err := c.readAndHandle(context.Background()); err == nil || !strings.Contains(err.Error(), "cancel server push") {
		t.Fatalf("push cancellation error = %v", err)
	}
}

func TestHandleHeadersAndDataFailures(t *testing.T) {
	meta := func(fields ...hpack.HeaderField) *http2.MetaHeadersFrame {
		return &http2.MetaHeadersFrame{HeadersFrame: &http2.HeadersFrame{
			FrameHeader: http2.FrameHeader{StreamID: 1, Flags: http2.FlagHeadersEndStream},
		}, Fields: fields}
	}
	for name, fields := range map[string][]hpack.HeaderField{
		"valid":            {{Name: ":status", Value: "200"}, {Name: "x-ok", Value: "yes"}},
		"missing status":   {{Name: "x-ok", Value: "yes"}},
		"invalid pseudo":   {{Name: ":method", Value: "GET"}},
		"invalid status":   {{Name: ":status", Value: "999"}},
		"duplicate status": {{Name: ":status", Value: "200"}, {Name: ":status", Value: "201"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newFrameClient(t, nil)
			c.streams[1] = &streamState{}
			frame := meta(fields...)
			if name == "valid" {
				if err := c.handleHeaders(frame); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := c.handleHeaders(frame); err == nil {
				t.Fatal("invalid response headers accepted")
			}
		})
	}

	c, _ := newFrameClient(t, nil)
	c.streams[1] = &streamState{statusSeen: true, recvWindow: 65535}
	wire := makeFrames(t, func(f *http2.Framer) error { return f.WriteData(3, true, []byte("x")) })
	fr, _ := http2.NewFramer(nil, bytes.NewReader(wire)).ReadFrame()
	if err := c.handleData(fr.(*http2.DataFrame)); err == nil {
		t.Fatal("data on unknown stream accepted")
	}
	wire = makeFrames(t, func(f *http2.Framer) error { return f.WriteData(1, true, []byte("x")) })
	fr, _ = http2.NewFramer(nil, bytes.NewReader(wire)).ReadFrame()
	c.connRecvWindow = 0
	if err := c.handleData(fr.(*http2.DataFrame)); err == nil {
		t.Fatal("flow-control violation accepted")
	}
}

func TestHandleHeadersBoundsAndSequences(t *testing.T) {
	meta := func(fields ...hpack.HeaderField) *http2.MetaHeadersFrame {
		return &http2.MetaHeadersFrame{HeadersFrame: &http2.HeadersFrame{
			FrameHeader: http2.FrameHeader{StreamID: 1, Flags: http2.FlagHeadersEndStream},
		}, Fields: fields}
	}
	c, _ := newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	truncated := meta(hpack.HeaderField{Name: ":status", Value: "200"})
	truncated.Truncated = true
	if err := c.handleHeaders(truncated); err != nil || !c.streams[1].done {
		t.Fatalf("truncated headers: %v, %+v", err, c.streams[1])
	}

	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	fields := make([]hpack.HeaderField, MaxHeaderFields+1)
	for i := range fields {
		fields[i] = hpack.HeaderField{Name: "x", Value: "y"}
	}
	if err := c.handleHeaders(meta(fields...)); err != nil || !c.streams[1].done {
		t.Fatalf("field bound: %v, %+v", err, c.streams[1])
	}

	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	oversized := meta(hpack.HeaderField{Name: "x", Value: strings.Repeat("a", MaxHeaderListBytes+1)})
	if err := c.handleHeaders(oversized); err != nil || !c.streams[1].done {
		t.Fatalf("oversized headers: %v, %+v", err, c.streams[1])
	}

	c, _ = newFrameClient(t, nil)
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: ":status", Value: "200"})); err == nil {
		t.Fatal("unknown stream headers accepted")
	}
	c.streams[1] = &streamState{done: true}
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: ":status", Value: "200"})); err == nil {
		t.Fatal("headers after end accepted")
	}

	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	informational := &http2.MetaHeadersFrame{HeadersFrame: &http2.HeadersFrame{FrameHeader: http2.FrameHeader{StreamID: 1}}, Fields: []hpack.HeaderField{{Name: ":status", Value: "100"}}}
	if err := c.handleHeaders(informational); err != nil || c.streams[1].statusSeen {
		t.Fatalf("informational headers: %v", err)
	}
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: ":status", Value: "200"})); err != nil || !c.streams[1].done {
		t.Fatalf("final headers: %v", err)
	}

	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	informational.Flags = http2.FlagHeadersEndStream
	if err := c.handleHeaders(informational); err == nil {
		t.Fatal("informational response ended the stream")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{statusSeen: true, recvWindow: 65535}
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: ":status", Value: "201"})); err == nil {
		t.Fatal("second response header block accepted")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: "x-trailer", Value: "v"})); err == nil {
		t.Fatal("trailers before status accepted")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{statusSeen: true, recvWindow: 65535}
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: "x-trailer", Value: "v"})); err != nil {
		t.Fatal(err)
	}
	if err := c.handleHeaders(meta(hpack.HeaderField{Name: "x-trailer", Value: "again"})); err == nil {
		t.Fatal("duplicate trailers accepted")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{headerBytes: MaxHeaderListBytes}
	if err := c.handleHeaders(&http2.MetaHeadersFrame{HeadersFrame: &http2.HeadersFrame{FrameHeader: http2.FrameHeader{StreamID: 1}}, Fields: []hpack.HeaderField{{Name: ":status", Value: "200"}}}); err != nil || !c.streams[1].done {
		t.Fatalf("aggregate response header bound: %v, %+v", err, c.streams[1])
	}
}

func TestFailureAndHeaderHelpers(t *testing.T) {
	c, _ := newFrameClient(t, nil)
	c.streams[1] = &streamState{}
	c.streams[3] = &streamState{done: true}
	c.failActive("stopped")
	if c.streams[1].result.Error != "stopped" || !c.streams[1].done || c.streams[3].result.Error != "" {
		t.Fatalf("failActive = %+v", c.streams)
	}

	if err := Validate(Request{Target: "api.example.test:443", Method: "CONNECT", Path: "/"}); err == nil {
		t.Fatal("CONNECT accepted")
	}
	for _, req := range []Request{
		{Target: "api.example.test:443", Method: "GET", Path: "/", Trailers: []Header{{Name: ":bad", Value: "x"}}},
		{Target: "api.example.test:443", Method: "GET", Path: "/", Headers: []Header{{Name: "te", Value: "gzip"}}},
		{Target: "api.example.test:443", Method: "GET", Path: "/", Streams: -1},
		{Target: "api.example.test:443", Method: "GET", Path: "/", Timeout: time.Millisecond},
	} {
		if err := Validate(req); err == nil {
			t.Errorf("invalid request accepted: %+v", req)
		}
	}
	if err := Validate(Request{Target: "api.example.test:443", Method: "GET", Path: "/", Trailers: manyHeaders(MaxHeaderFields)}); err == nil {
		t.Fatal("too many trailer fields accepted")
	}
	if err := Validate(Request{Target: "api.example.test:443", Method: "GET", Path: "/", Trailers: []Header{{Name: "x-large", Value: strings.Repeat("a", MaxHeaderListBytes)}}}); err == nil {
		t.Fatal("oversized trailers accepted")
	}
	if err := Validate(Request{Target: "api.example.test:443", Method: "GET", Path: "/",
		Headers:  []Header{{Name: "x-header", Value: strings.Repeat("a", 40000)}},
		Trailers: []Header{{Name: "x-trailer", Value: strings.Repeat("b", 30000)}},
	}); err == nil {
		t.Fatal("combined request header list exceeded its bound without rejection")
	}
	if err := Validate(Request{Target: "api.example.test:443", Method: "GET", Path: "/", Headers: []Header{{Name: "te", Value: "trailers"}}}); err != nil {
		t.Fatalf("TE trailers rejected: %v", err)
	}
	if err := Validate(Request{Target: "api.example.test:443", Method: "G!T", Path: "/"}); err != nil {
		t.Fatalf("valid token punctuation rejected: %v", err)
	}
	if validToken(strings.Repeat("a", 33)) || !validToken("GET!") {
		t.Fatal("token validation bounds are wrong")
	}
	if validHeaderName("x bad") || validHeaderValue("bad\x7f") {
		t.Fatal("header validation accepted invalid bytes")
	}
	if _, _, err := normalizeHeaders(manyHeaders(MaxHeaderFields + 1)); err == nil {
		t.Fatal("too many normalized fields accepted")
	}
	if _, _, err := normalizeHeaders([]Header{{Name: "x bad", Value: "v"}}); err == nil {
		t.Fatal("invalid name accepted")
	}
	if _, _, err := normalizeHeaders([]Header{{Name: "x", Value: "v\x00"}}); err == nil {
		t.Fatal("invalid value accepted")
	}
}

func TestTargetAuthorityValidation(t *testing.T) {
	for _, target := range []string{"", " api.example.test:443", "api.example.test", "api.example.test:0", "api.example.test:65536", "api.example.test:bad", "host.:443", "[fe80::1%eth0]:443", "-bad.example:443", "a..b:443", "a_.example:443", strings.Repeat("a", 64) + ".test:443", strings.Repeat("a", 254) + ":443"} {
		if _, err := targetAuthority(target); err == nil {
			t.Errorf("target %q accepted", target)
		}
	}
	for _, target := range []string{"api.example.test:443", "127.0.0.1:443", "[::1]:443"} {
		if _, err := targetAuthority(target); err != nil {
			t.Errorf("valid target %q rejected: %v", target, err)
		}
	}
}

func TestProtocolErrorPaths(t *testing.T) {
	badSettings := makeFrames(t, func(f *http2.Framer) error {
		return f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: ^uint32(0)})
	})
	f, err := http2.NewFramer(nil, bytes.NewReader(badSettings)).ReadFrame()
	if err == nil || f != nil {
		t.Fatal("invalid peer setting was not rejected by the frame parser")
	}
	c, _ := newFrameClient(t, nil)
	c.streams[1] = &streamState{sendWindow: 65535}
	if err := c.writeRequestBody(context.Background(), 1, Request{Body: []byte("body")}); err != nil {
		t.Fatal(err)
	}
	if !c.streams[1].requestEnded {
		t.Fatal("request body did not end the stream")
	}
	c, _ = newFrameClient(t, nil)
	c.peerMaxFrameSize = 2
	c.streams[1] = &streamState{sendWindow: 65535}
	if err := c.writeRequestBody(context.Background(), 1, Request{Body: []byte("body")}); err != nil {
		t.Fatal(err)
	}
	if c.conn.(*frameConn).output.Len() == 0 {
		t.Fatal("bounded DATA frames were not written")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{sendWindow: 65535}
	c.conn.(*frameConn).writeErr = io.ErrClosedPipe
	if err := c.writeRequestBody(context.Background(), 1, Request{Body: []byte("body")}); err == nil {
		t.Fatal("DATA write error was ignored")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{sendWindow: 65535}
	if err := c.writeRequestBody(context.Background(), 1, Request{Trailers: []Header{{Name: ":invalid", Value: "x"}}}); err == nil {
		t.Fatal("invalid trailers accepted")
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{sendWindow: 65535}
	c.conn.(*frameConn).writeErr = io.ErrClosedPipe
	if err := c.writeRequestBody(context.Background(), 1, Request{Trailers: []Header{{Name: "x-end", Value: "done"}}}); err == nil {
		t.Fatal("trailer write error was ignored")
	}
	c, _ = newFrameClient(t, nil)
	if err := c.writeRequestHeaders(1, Request{Method: "GET", Path: "/", Headers: []Header{{Name: "bad name", Value: "x"}}}, true); err == nil {
		t.Fatal("invalid request header accepted")
	}
	reset := makeFrames(t, func(f *http2.Framer) error { return f.WriteRSTStream(1, http2.ErrCodeCancel) })
	c, _ = newFrameClient(t, reset)
	c.streams[1] = &streamState{sendWindow: 0}
	if err := c.writeRequestBody(context.Background(), 1, Request{Body: []byte("body")}); err != nil {
		t.Fatal(err)
	}
	if !c.streams[1].done {
		t.Fatal("reset stream remained active")
	}

	data := makeFrames(t, func(f *http2.Framer) error { return f.WriteData(1, false, []byte("x")) })
	fr, err := http2.NewFramer(nil, bytes.NewReader(data)).ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{statusSeen: true, recvWindow: 65535}
	c.conn.(*frameConn).writeErr = io.ErrClosedPipe
	if err := c.handleData(fr.(*http2.DataFrame)); err == nil || !strings.Contains(err.Error(), "connection receive window") {
		t.Fatalf("connection WINDOW_UPDATE failure = %v", err)
	}
	c, wire := newFrameClient(t, nil)
	c.streams[1] = &streamState{statusSeen: true, recvWindow: 65535}
	wire.failAt = 13
	if err := c.handleData(fr.(*http2.DataFrame)); err == nil || !strings.Contains(err.Error(), "stream receive window") {
		t.Fatalf("stream WINDOW_UPDATE failure = %v", err)
	}

	oversizedData := makeFrames(t, func(f *http2.Framer) error { return f.WriteData(1, false, bytesOf(100)) })
	fr, err = http2.NewFramer(nil, bytes.NewReader(oversizedData)).ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	c, _ = newFrameClient(t, nil)
	c.streams[1] = &streamState{statusSeen: true, recvWindow: 65535}
	c.streams[3] = &streamState{}
	c.responseBodyBytes = MaxAggregateBodySize - 1
	if err := c.handleData(fr.(*http2.DataFrame)); !errors.Is(err, errAggregateLimit) {
		t.Fatalf("aggregate response error = %v", err)
	}
	if !c.streams[3].done || c.streams[3].result.Error == "" {
		t.Fatalf("remaining stream was not cancelled: %+v", c.streams[3])
	}

	ack := makeFrames(t, func(f *http2.Framer) error { return f.WriteSettingsAck() })
	c, _ = newFrameClient(t, ack)
	if err := c.readAndHandle(context.Background()); err != nil {
		t.Fatalf("settings ACK frame: %v", err)
	}
}

func TestCallWithInjectedWire(t *testing.T) {
	response := func(t *testing.T, settings []http2.Setting, responseFields []hpack.HeaderField, body []byte) []byte {
		t.Helper()
		block, err := encodeFields(responseFields)
		if err != nil {
			t.Fatal(err)
		}
		return makeFrames(t, func(f *http2.Framer) error {
			if err := f.WriteSettings(settings...); err != nil {
				return err
			}
			if len(responseFields) > 0 {
				if err := f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true, EndStream: len(body) == 0}); err != nil {
					return err
				}
			}
			for offset := 0; offset < len(body); {
				end := offset + MaxFrameBytes
				if end > len(body) {
					end = len(body)
				}
				if err := f.WriteData(1, end == len(body), body[offset:end]); err != nil {
					return err
				}
				offset = end
			}
			return nil
		})
	}
	dial := func(wire *frameConn) func(context.Context, string, string) (net.Conn, error) {
		return func(_ context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != "api.example.test:443" {
				t.Errorf("dial(%q, %q)", network, addr)
			}
			return wire, nil
		}
	}
	input := response(t, nil, []hpack.HeaderField{{Name: ":status", Value: "204"}}, nil)
	wire := &frameConn{input: bytes.NewReader(input)}
	result, err := call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true}, dial(wire))
	if err != nil || result.Error != "" || result.Protocol != "h2c" || len(result.Streams) != 1 || result.Streams[0].Status != 204 {
		t.Fatalf("default call result = %+v, %v", result, err)
	}

	wire = &frameConn{input: bytes.NewReader(response(t, []http2.Setting{{ID: http2.SettingMaxConcurrentStreams, Val: 1}}, nil, nil))}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true, Streams: 2}, dial(wire))
	if err != nil || !strings.Contains(result.Error, "permits at most 1") {
		t.Fatalf("stream limit result = %+v, %v", result, err)
	}

	wire = &frameConn{input: bytes.NewReader(nil)}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true}, dial(wire))
	if err != nil || !strings.Contains(result.Error, "read peer settings") {
		t.Fatalf("settings read result = %+v, %v", result, err)
	}
	block, err := encodeFields([]hpack.HeaderField{{Name: ":status", Value: "200"}})
	if err != nil {
		t.Fatal(err)
	}
	partialResponse := makeFrames(t, func(f *http2.Framer) error {
		if err := f.WriteSettings(); err != nil {
			return err
		}
		return f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true})
	})
	wire = &frameConn{input: bytes.NewReader(partialResponse)}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true}, dial(wire))
	if err != nil || !strings.Contains(result.Error, "read HTTP/2 frame") || len(result.Streams) != 1 || result.Streams[0].Error == "" {
		t.Fatalf("response read failure result = %+v, %v", result, err)
	}

	failedDial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dial denied") }
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true}, failedDial)
	if err != nil || !strings.Contains(result.Error, "dial denied") {
		t.Fatalf("dial failure result = %+v, %v", result, err)
	}

	wire = &frameConn{input: bytes.NewReader(input), deadlineErr: errors.New("deadline failed")}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true}, dial(wire))
	if err != nil || !strings.Contains(result.Error, "set connection deadline") {
		t.Fatalf("deadline result = %+v, %v", result, err)
	}

	wire = &frameConn{input: bytes.NewReader(input), failAt: len(clientPreface) + 21 + 9}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "GET", Path: "/", Plaintext: true}, dial(wire))
	if err != nil || len(result.Streams) != 1 || !strings.Contains(result.Streams[0].Error, "write request headers") {
		t.Fatalf("header write result = %+v, %v", result, err)
	}

	zeroWindow := []http2.Setting{{ID: http2.SettingInitialWindowSize, Val: 0}}
	wire = &frameConn{input: bytes.NewReader(response(t, zeroWindow, nil, nil))}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "POST", Path: "/", Plaintext: true, Body: []byte("body")}, dial(wire))
	if err != nil || !strings.Contains(result.Error, "read HTTP/2 frame") {
		t.Fatalf("body flow failure result = %+v, %v", result, err)
	}

	largeResponse := bytesOf(MaxAggregateBodySize + 1)
	wire = &frameConn{input: bytes.NewReader(response(t, zeroWindow, []hpack.HeaderField{{Name: ":status", Value: "200"}}, largeResponse))}
	result, err = call(context.Background(), Request{Target: "api.example.test:443", Method: "POST", Path: "/", Plaintext: true, Body: []byte("body")}, dial(wire))
	if err != nil || !result.Truncated || len(result.Streams) != 1 || !result.Streams[0].BodyTruncated {
		t.Fatalf("aggregate while sending result = %+v, %v", result, err)
	}
}

func encodeFields(fields []hpack.HeaderField) ([]byte, error) {
	var out bytes.Buffer
	enc := hpack.NewEncoder(&out)
	for _, field := range fields {
		if err := enc.WriteField(field); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}
