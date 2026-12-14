// Package h2engine sends bounded HTTP/2 requests over TLS or h2c. It uses
// x/net/http2's Framer and HPACK implementation so frame parsing and header
// compression remain library-owned while the engine controls streams, flow
// control, request bounds and response capture.
package h2engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"tester-harness/internal/h2transport"
)

const (
	MaxFrameBytes        = 16 << 10
	MaxHeaderListBytes   = 64 << 10
	MaxHeaderFields      = 100
	MaxRequestBodyBytes  = 1 << 20
	MaxAggregateBodySize = 4 << 20
	MaxStreams           = 10
	MaxTimeout           = 300 * time.Second
	defaultTimeout       = 30 * time.Second
	maxWindow            = 1<<31 - 1
)

const clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Environment variables the executor hands sandboxed probes for per-vantage
// HTTP/2 fingerprint and header-order shaping.
const (
	envH2Profile   = "HARNESS_OPSEC_H2_PROFILE"
	envHeaderOrder = "HARNESS_OPSEC_HEADER_ORDER"
)

var errAggregateLimit = errors.New("aggregate response body limit reached")

// Header is one regular HTTP/2 header field. Pseudo-headers are never accepted
// from callers; authority and scheme are derived from the target and transport.
type Header struct {
	Name  string
	Value string
}

// Request describes one HTTP request, repeated on Streams concurrent streams.
type Request struct {
	Target    string
	Method    string
	Path      string
	Headers   []Header
	Trailers  []Header
	Body      []byte
	Streams   int
	Timeout   time.Duration
	Plaintext bool
	TLSConfig *tls.Config
	Proxy     h2transport.ProxyFunc
	// Profile overrides the HTTP/2 fingerprint variant for this call; empty
	// uses HARNESS_OPSEC_H2_PROFILE, then the engine's published default.
	Profile string
}

// StreamResult is one response. Body is base64 so arbitrary bytes survive the
// JSON tool response; BodyTruncated means the aggregate response cap was hit.
type StreamResult struct {
	Index         int                 `json:"index"`
	Status        int                 `json:"status,omitempty"`
	Headers       map[string][]string `json:"headers,omitempty"`
	Trailers      map[string][]string `json:"trailers,omitempty"`
	BodyBase64    string              `json:"body_base64,omitempty"`
	BodyTruncated bool                `json:"body_truncated,omitempty"`
	Error         string              `json:"error,omitempty"`
}

// Result is the bounded result for a single tool call.
type Result struct {
	Target    string         `json:"target"`
	Protocol  string         `json:"protocol"`
	Streams   []StreamResult `json:"streams,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// Validate rejects malformed or over-limit requests before opening a socket.
func Validate(req Request) error {
	if _, err := targetAuthority(req.Target); err != nil {
		return err
	}
	if !validToken(req.Method) {
		return errors.New("method must be an HTTP token")
	}
	if strings.EqualFold(req.Method, http.MethodConnect) {
		return errors.New("CONNECT is not supported; requests use the scoped target as their authority")
	}
	if req.Path == "" || !strings.HasPrefix(req.Path, "/") || strings.HasPrefix(req.Path, "//") || strings.Contains(req.Path, "#") {
		return errors.New("path must be an origin-form path beginning with one slash")
	}
	u, err := url.ParseRequestURI(req.Path)
	if err != nil || u.IsAbs() || u.Host != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("path must be an origin-form path with no authority or fragment")
	}
	if len(req.Body) > MaxRequestBodyBytes {
		return fmt.Errorf("request body exceeds %d bytes", MaxRequestBodyBytes)
	}
	streams := req.Streams
	if streams == 0 {
		streams = 1
	}
	if streams < 1 || streams > MaxStreams {
		return fmt.Errorf("streams must be between 1 and %d", MaxStreams)
	}
	timeout := req.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	if timeout < time.Second || timeout > MaxTimeout {
		return fmt.Errorf("timeout must be between 1 and %d seconds", int(MaxTimeout/time.Second))
	}
	_, headerBytes, err := normalizeHeaders(req.Headers)
	if err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	_, trailerBytes, err := normalizeHeaders(req.Trailers)
	if err != nil {
		return fmt.Errorf("trailers: %w", err)
	}
	fields := 4 + len(req.Headers) + len(req.Trailers) // request pseudo-fields and regular fields
	if len(req.Trailers) > 0 {
		fields++ // the engine declares trailers in the initial header block
	}
	if len(req.Body) > 0 {
		fields++ // the engine supplies a matching content-length
	}
	if fields > MaxHeaderFields {
		return fmt.Errorf("request headers and trailers exceed %d fields", MaxHeaderFields)
	}
	methodSize := uint64(len(":method") + len(req.Method) + 32)
	scheme := "https"
	if req.Plaintext {
		scheme = "http"
	}
	listSize := headerBytes + trailerBytes + methodSize + uint64(len(":scheme")+len(scheme)+32) +
		uint64(len(":authority")+len(req.Target)+32) + uint64(len(":path")+len(req.Path)+32)
	if len(req.Body) > 0 {
		listSize += uint64(len("content-length") + len(strconv.Itoa(len(req.Body))) + 32)
	}
	if len(req.Trailers) > 0 {
		var declared []string
		for _, trailer := range req.Trailers {
			declared = append(declared, http.CanonicalHeaderKey(strings.ToLower(trailer.Name)))
		}
		sort.Strings(declared)
		listSize += uint64(len("trailer") + len(strings.Join(declared, ", ")) + 32)
	}
	if listSize > MaxHeaderListBytes {
		return fmt.Errorf("request header list exceeds %d bytes", MaxHeaderListBytes)
	}
	return nil
}

// Call opens one connection, sends one request per stream, and returns bounded
// response data. Network/protocol failures are stored in Result.Error or in an
// individual stream's Error.
func Call(ctx context.Context, req Request) (Result, error) {
	return call(ctx, req, nil)
}

func call(ctx context.Context, req Request, dialer func(context.Context, string, string) (net.Conn, error)) (Result, error) {
	result := Result{Target: req.Target, Protocol: "h2"}
	if req.Plaintext {
		result.Protocol = "h2c"
	}
	if err := Validate(req); err != nil {
		return result, err
	}
	if req.Streams == 0 {
		req.Streams = 1
	}
	if req.Timeout == 0 {
		req.Timeout = defaultTimeout
	}

	callCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	client, cleanup, err := dialAndHandshake(callCtx, req.Target, req.Plaintext, req.TLSConfig, req.Proxy, dialer, req.Profile)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	defer cleanup()
	if req.Streams > int(client.peerMaxStreams) {
		result.Error = fmt.Sprintf("target permits at most %d concurrent streams; reduce streams from %d", client.peerMaxStreams, req.Streams)
		return result, nil
	}

	for i := 0; i < req.Streams; i++ {
		id := uint32(2*i + 1)
		state := &streamState{result: StreamResult{Index: i + 1}, sendWindow: int64(client.peerInitialWindow), recvWindow: 65535}
		client.streams[id] = state
		client.order = append(client.order, id)
	}
	for _, id := range client.order {
		state := client.streams[id]
		endStream := len(req.Body) == 0 && len(req.Trailers) == 0
		if err := client.writeRequestHeaders(id, req, endStream); err != nil {
			client.failActive(fmt.Sprintf("write request headers: %v", err))
			result.Error = err.Error()
			return client.finish(result), nil
		}
		state.requestStarted = true
		if endStream {
			state.requestEnded = true
		}
	}
	for _, id := range client.order {
		if err := client.writeRequestBody(callCtx, id, req); err != nil {
			if errors.Is(err, errAggregateLimit) {
				result.Truncated = true
				result.Error = fmt.Sprintf("aggregate response body exceeded %d bytes; remaining streams were cancelled", MaxAggregateBodySize)
				return client.finish(result), nil
			}
			client.failActive(err.Error())
			result.Error = err.Error()
			return client.finish(result), nil
		}
	}
	for !client.allDone() {
		if err := client.readAndHandle(callCtx); err != nil {
			if errors.Is(err, errAggregateLimit) {
				result.Truncated = true
				result.Error = fmt.Sprintf("aggregate response body exceeded %d bytes; remaining streams were cancelled", MaxAggregateBodySize)
				break
			}
			client.failActive(err.Error())
			result.Error = err.Error()
			break
		}
	}
	return client.finish(result), nil
}

// dialAndHandshake dials target (directly or through a proxy CONNECT tunnel),
// negotiates TLS with ALPN h2 or uses h2c prior knowledge, builds the bounded
// framer/HPACK codec, and completes the client preface and SETTINGS exchange.
// ctx governs the whole-call deadline; the returned cleanup closes the
// connection. It is shared by Call and the resilience probes.
func dialAndHandshake(ctx context.Context, target string, plaintext bool, tlsConfig *tls.Config, proxy h2transport.ProxyFunc, dialer func(context.Context, string, string) (net.Conn, error), profileName string) (*clientConn, func(), error) {
	host, err := targetAuthority(target)
	if err != nil {
		return nil, nil, err
	}
	scheme := "https"
	if plaintext {
		scheme = "http"
	}
	if dialer == nil {
		dialer = h2transport.TunnelDialer(proxy, scheme)
	}
	conn, err := dialer(ctx, "tcp", target)
	if err != nil {
		return nil, nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	cleanup := func() {
		stopClose()
		_ = conn.Close()
	}
	ok := false
	defer func() {
		if !ok {
			cleanup()
		}
	}()
	if deadline, has := ctx.Deadline(); has {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, nil, fmt.Errorf("set connection deadline: %w", err)
		}
	}
	if !plaintext {
		cfg := &tls.Config{}
		if tlsConfig != nil {
			cfg = tlsConfig.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		cfg.NextProtos = []string{"h2"}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, nil, fmt.Errorf("TLS handshake: %w", err)
		}
		if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
			return nil, nil, fmt.Errorf("target negotiated ALPN %q, want h2", proto)
		}
		conn = tlsConn
	}

	profile := fingerprintProfileFor(profileName)
	client := &clientConn{conn: conn, streams: make(map[uint32]*streamState), profile: profile,
		connSendWindow: 65535, connRecvWindow: 65535, peerInitialWindow: 65535,
		peerMaxFrameSize: 16384, peerMaxStreams: ^uint32(0)}
	client.framer = http2.NewFramer(conn, conn)
	client.framer.SetMaxReadFrameSize(MaxFrameBytes)
	decoder := hpack.NewDecoder(4096, nil)
	decoder.SetAllowedMaxDynamicTableSize(4096)
	decoder.SetMaxStringLength(MaxHeaderListBytes)
	client.framer.ReadMetaHeaders = decoder
	client.framer.MaxHeaderListSize = MaxHeaderListBytes
	client.encoder = hpack.NewEncoder(&client.headerBlock)
	client.encoder.SetMaxDynamicTableSizeLimit(4096)
	client.encoder.SetMaxDynamicTableSize(4096)
	if err := client.prefaceAndSettings(); err != nil {
		return nil, nil, err
	}
	if err := client.awaitSettings(ctx); err != nil {
		return nil, nil, err
	}
	ok = true
	return client, cleanup, nil
}

type clientConn struct {
	conn    net.Conn
	framer  *http2.Framer
	encoder *hpack.Encoder
	profile fingerprintProfile

	headerBlock bytes.Buffer
	streams     map[uint32]*streamState
	order       []uint32

	connSendWindow    int64
	connRecvWindow    int64
	peerInitialWindow uint32
	peerMaxFrameSize  uint32
	peerMaxStreams    uint32
	responseBodyBytes int
}

type streamState struct {
	result         StreamResult
	body           []byte
	headers        map[string][]string
	trailers       map[string][]string
	headerBytes    uint64
	headerFields   int
	sendWindow     int64
	recvWindow     int64
	statusSeen     bool
	trailersSeen   bool
	requestStarted bool
	requestEnded   bool
	done           bool
}

// clientSettings is the SETTINGS frame every connection opens with, and
// pseudoHeaderOrder the order request pseudo-headers are sent in. Together
// with sending no connection WINDOW_UPDATE and no PRIORITY at the start, they
// are the engine's HTTP/2 fingerprint (see ClientFingerprint).
var (
	defaultProfile = fingerprintProfile{
		name: "default",
		settings: []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: 4096},
			{ID: http2.SettingMaxHeaderListSize, Val: MaxHeaderListBytes},
		},
		pseudoOrder: []string{":method", ":scheme", ":authority", ":path"},
		headerOrder: []string{"user-agent", "accept", "accept-language", "accept-encoding", "content-type", "referer", "origin"},
	}
	fingerprintProfiles = map[string]fingerprintProfile{
		"h2-a": {
			name: "h2-a",
			settings: []http2.Setting{
				{ID: http2.SettingHeaderTableSize, Val: 65536},
				{ID: http2.SettingEnablePush, Val: 0},
				{ID: http2.SettingInitialWindowSize, Val: 6291456},
				{ID: http2.SettingMaxHeaderListSize, Val: 262144},
			},
			windowUpdate: 15663105,
			pseudoOrder:  []string{":method", ":scheme", ":authority", ":path"},
			headerOrder:  []string{"accept", "user-agent", "accept-language", "accept-encoding", "referer", "origin", "content-type"},
		},
		"h2-b": {
			name: "h2-b",
			settings: []http2.Setting{
				{ID: http2.SettingHeaderTableSize, Val: 65536},
				{ID: http2.SettingEnablePush, Val: 0},
				{ID: http2.SettingMaxFrameSize, Val: 16384},
				{ID: http2.SettingMaxHeaderListSize, Val: 262144},
			},
			windowUpdate: 10420224,
			pseudoOrder:  []string{":method", ":scheme", ":path", ":authority"},
			headerOrder:  []string{"user-agent", "accept", "referer", "accept-language", "accept-encoding", "origin", "content-type"},
		},
		"h2-c": {
			name: "h2-c",
			settings: []http2.Setting{
				{ID: http2.SettingHeaderTableSize, Val: 4096},
				{ID: http2.SettingEnablePush, Val: 0},
				{ID: http2.SettingMaxHeaderListSize, Val: MaxHeaderListBytes},
			},
			pseudoOrder: []string{":method", ":path", ":scheme", ":authority"},
			headerOrder: []string{"content-type", "accept", "user-agent", "accept-language", "accept-encoding", "origin", "referer"},
		},
	}
)

// fingerprintProfile is one HTTP/2 client fingerprint variant: SETTINGS list,
// initial connection WINDOW_UPDATE increment, pseudo-header order and regular
// header order.
type fingerprintProfile struct {
	name         string
	settings     []http2.Setting
	windowUpdate uint32
	pseudoOrder  []string
	headerOrder  []string
}

func fingerprintProfileFor(name string) fingerprintProfile {
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(os.Getenv(envH2Profile))
	}
	if p, ok := fingerprintProfiles[name]; ok {
		return p
	}
	return defaultProfile
}

// ClientFingerprint is the engine's default HTTP/2 client fingerprint in the
// Akamai format an HTTP/2-terminating edge computes: the SETTINGS sent
// (id:value, in order), the initial connection WINDOW_UPDATE increment, the
// PRIORITY frames sent before the request (0 for none), and the pseudo-header
// order by initial. Every connection opened with a profile shows its variant.
func ClientFingerprint() string { return ClientFingerprintFor("") }

// ClientFingerprintFor is the Akamai-format fingerprint of a named variant
// (empty or unknown = the default).
func ClientFingerprintFor(profile string) string {
	p := fingerprintProfileFor(profile)
	settings := make([]string, len(p.settings))
	for i, s := range p.settings {
		settings[i] = fmt.Sprintf("%d:%d", s.ID, s.Val)
	}
	order := make([]string, len(p.pseudoOrder))
	for i, name := range p.pseudoOrder {
		order[i] = name[1:2]
	}
	return fmt.Sprintf("%s|%d|0|%s", strings.Join(settings, ";"), p.windowUpdate, strings.Join(order, ","))
}

func (c *clientConn) effectiveProfile() fingerprintProfile {
	if c.profile.settings == nil && c.profile.pseudoOrder == nil {
		return fingerprintProfileFor(c.profile.name)
	}
	if c.profile.settings == nil {
		c.profile.settings = defaultProfile.settings
	}
	if len(c.profile.pseudoOrder) == 0 {
		c.profile.pseudoOrder = defaultProfile.pseudoOrder
	}
	if len(c.profile.headerOrder) == 0 {
		c.profile.headerOrder = defaultProfile.headerOrder
	}
	return c.profile
}

func (c *clientConn) prefaceAndSettings() error {
	p := c.effectiveProfile()
	if _, err := io.WriteString(c.conn, clientPreface); err != nil {
		return fmt.Errorf("write client preface: %w", err)
	}
	if err := c.framer.WriteSettings(p.settings...); err != nil {
		return fmt.Errorf("write client settings: %w", err)
	}
	if p.windowUpdate > 0 {
		if err := c.framer.WriteWindowUpdate(0, p.windowUpdate); err != nil {
			return fmt.Errorf("write initial window update: %w", err)
		}
	}
	return nil
}

func (c *clientConn) awaitSettings(ctx context.Context) error {
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			return fmt.Errorf("read peer settings: %w", err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			if err := c.applySettings(f); err != nil {
				return err
			}
			if err := c.framer.WriteSettingsAck(); err != nil {
				return fmt.Errorf("acknowledge peer settings: %w", err)
			}
			return nil
		case *http2.PingFrame:
			if !f.IsAck() {
				if err := c.framer.WritePing(true, f.Data); err != nil {
					return fmt.Errorf("acknowledge peer ping: %w", err)
				}
			}
		case *http2.GoAwayFrame:
			return fmt.Errorf("peer sent GOAWAY before requests (code %s)", f.ErrCode)
		case *http2.WindowUpdateFrame:
			if err := c.applyWindowUpdate(f); err != nil {
				return err
			}
		default:
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			return fmt.Errorf("peer sent %s before its initial SETTINGS frame", frame.Header().Type)
		}
	}
}

func (c *clientConn) applySettings(f *http2.SettingsFrame) error {
	oldInitial := int64(c.peerInitialWindow)
	if err := f.ForeachSetting(func(s http2.Setting) error {
		switch s.ID {
		case http2.SettingInitialWindowSize:
			c.peerInitialWindow = s.Val
		case http2.SettingMaxFrameSize:
			c.peerMaxFrameSize = s.Val
		case http2.SettingMaxConcurrentStreams:
			c.peerMaxStreams = s.Val
		}
		return nil
	}); err != nil {
		return fmt.Errorf("invalid peer settings: %w", err)
	}
	delta := int64(c.peerInitialWindow) - oldInitial
	for _, stream := range c.streams {
		stream.sendWindow += delta
		if stream.sendWindow > maxWindow {
			return errors.New("peer initial window overflows a stream window")
		}
	}
	return nil
}

func (c *clientConn) applyWindowUpdate(f *http2.WindowUpdateFrame) error {
	increment := int64(f.Increment)
	if increment == 0 {
		return errors.New("peer sent a zero WINDOW_UPDATE increment")
	}
	if f.StreamID == 0 {
		if c.connSendWindow+increment > maxWindow {
			return errors.New("peer connection WINDOW_UPDATE overflows the send window")
		}
		c.connSendWindow += increment
		return nil
	}
	stream, ok := c.streams[f.StreamID]
	if !ok {
		return fmt.Errorf("peer sent WINDOW_UPDATE on unknown stream %d", f.StreamID)
	}
	if stream.done {
		return nil
	}
	if stream.sendWindow+increment > maxWindow {
		return fmt.Errorf("peer stream %d WINDOW_UPDATE overflows the send window", f.StreamID)
	}
	stream.sendWindow += increment
	return nil
}

func (c *clientConn) writeRequestHeaders(id uint32, req Request, endStream bool) error {
	headers, _, err := normalizeHeaders(req.Headers)
	if err != nil {
		return err
	}
	scheme := "https"
	if req.Plaintext {
		scheme = "http"
	}
	profile := c.effectiveProfile()
	pseudo := map[string]string{":method": req.Method, ":scheme": scheme, ":authority": req.Target, ":path": req.Path}
	fields := make([]hpack.HeaderField, 0, len(profile.pseudoOrder)+len(headers))
	for _, name := range profile.pseudoOrder {
		fields = append(fields, hpack.HeaderField{Name: name, Value: pseudo[name]})
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, strings.ToLower(key))
	}
	order := profile.headerOrder
	if envOrder := strings.TrimSpace(os.Getenv(envHeaderOrder)); envOrder != "" {
		order = strings.Split(envOrder, ",")
	}
	rank := make(map[string]int, len(order))
	for i, name := range order {
		rank[strings.ToLower(strings.TrimSpace(name))] = i
	}
	sort.SliceStable(keys, func(i, j int) bool {
		ri, oki := rank[keys[i]]
		rj, okj := rank[keys[j]]
		if oki != okj {
			return oki
		}
		if oki && ri != rj {
			return ri < rj
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		for _, value := range headers[http.CanonicalHeaderKey(key)] {
			fields = append(fields, hpack.HeaderField{Name: key, Value: value})
		}
	}
	if len(req.Trailers) > 0 {
		var declared []string
		for _, trailer := range req.Trailers {
			declared = append(declared, http.CanonicalHeaderKey(strings.ToLower(trailer.Name)))
		}
		sort.Strings(declared)
		fields = append(fields, hpack.HeaderField{Name: "trailer", Value: strings.Join(declared, ", ")})
	}
	if len(req.Body) > 0 {
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(req.Body))})
	}
	return c.writeHeaderBlock(id, fields, endStream)
}

func (c *clientConn) writeRequestBody(ctx context.Context, id uint32, req Request) error {
	stream := c.streams[id]
	if stream.done || stream.requestEnded {
		return nil
	}
	for offset := 0; offset < len(req.Body); {
		if stream.done {
			return nil
		}
		available := c.connSendWindow
		if stream.sendWindow < available {
			available = stream.sendWindow
		}
		if available <= 0 {
			if err := c.readAndHandle(ctx); err != nil {
				return err
			}
			continue
		}
		n := len(req.Body) - offset
		if int64(n) > available {
			n = int(available)
		}
		if n > int(c.peerMaxFrameSize) {
			n = int(c.peerMaxFrameSize)
		}
		last := offset+n == len(req.Body) && len(req.Trailers) == 0
		if err := c.framer.WriteData(id, last, req.Body[offset:offset+n]); err != nil {
			return fmt.Errorf("write request body on stream %d: %w", id, err)
		}
		c.connSendWindow -= int64(n)
		stream.sendWindow -= int64(n)
		offset += n
		if last {
			stream.requestEnded = true
		}
	}
	if len(req.Trailers) > 0 && !stream.done {
		trailers, _, err := normalizeHeaders(req.Trailers)
		if err != nil {
			return err
		}
		fields := headerFields(trailers)
		if err := c.writeHeaderBlock(id, fields, true); err != nil {
			return fmt.Errorf("write request trailers on stream %d: %w", id, err)
		}
		stream.requestEnded = true
	}
	return nil
}

func (c *clientConn) writeHeaderBlock(id uint32, fields []hpack.HeaderField, endStream bool) error {
	c.headerBlock.Reset()
	for _, field := range fields {
		if err := c.encoder.WriteField(field); err != nil {
			return err
		}
	}
	block := c.headerBlock.Bytes()
	first := true
	for len(block) > 0 || first {
		n := len(block)
		if n > int(c.peerMaxFrameSize) {
			n = int(c.peerMaxFrameSize)
		}
		fragment := block[:n]
		block = block[n:]
		endHeaders := len(block) == 0
		if first {
			if err := c.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: fragment, EndStream: endStream, EndHeaders: endHeaders}); err != nil {
				return err
			}
			first = false
		} else if err := c.framer.WriteContinuation(id, endHeaders, fragment); err != nil {
			return err
		}
	}
	return nil
}

func (c *clientConn) readAndHandle(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	frame, err := c.framer.ReadFrame()
	if err != nil {
		return fmt.Errorf("read HTTP/2 frame: %w", err)
	}
	switch f := frame.(type) {
	case *http2.SettingsFrame:
		if f.IsAck() {
			return nil
		}
		if err := c.applySettings(f); err != nil {
			return err
		}
		if err := c.framer.WriteSettingsAck(); err != nil {
			return fmt.Errorf("acknowledge peer settings: %w", err)
		}
	case *http2.WindowUpdateFrame:
		return c.applyWindowUpdate(f)
	case *http2.PingFrame:
		if !f.IsAck() {
			if err := c.framer.WritePing(true, f.Data); err != nil {
				return fmt.Errorf("acknowledge peer ping: %w", err)
			}
		}
	case *http2.MetaHeadersFrame:
		return c.handleHeaders(f)
	case *http2.DataFrame:
		return c.handleData(f)
	case *http2.RSTStreamFrame:
		if stream := c.streams[f.StreamID]; stream != nil {
			stream.result.Error = "peer reset stream: " + f.ErrCode.String()
			stream.done = true
		}
	case *http2.GoAwayFrame:
		for id, stream := range c.streams {
			if id > f.LastStreamID && !stream.done {
				stream.result.Error = "peer GOAWAY: " + f.ErrCode.String()
				stream.done = true
			}
		}
	case *http2.PushPromiseFrame:
		if err := c.framer.WriteRSTStream(f.PromiseID, http2.ErrCodeCancel); err != nil {
			return fmt.Errorf("cancel server push: %w", err)
		}
	}
	return nil
}

func (c *clientConn) handleHeaders(frame *http2.MetaHeadersFrame) error {
	id := frame.Header().StreamID
	stream := c.streams[id]
	if stream == nil {
		return fmt.Errorf("headers arrived on unknown stream %d", id)
	}
	if stream.done {
		return fmt.Errorf("headers arrived after stream %d ended", id)
	}
	if frame.Truncated {
		stream.result.Error = fmt.Sprintf("response header list exceeds %d bytes", MaxHeaderListBytes)
		stream.done = true
		return c.framer.WriteRSTStream(id, http2.ErrCodeCancel)
	}
	if len(frame.Fields) > MaxHeaderFields-stream.headerFields {
		stream.result.Error = fmt.Sprintf("response exceeds %d header fields", MaxHeaderFields)
		stream.done = true
		return c.framer.WriteRSTStream(id, http2.ErrCodeCancel)
	}
	stream.headerFields += len(frame.Fields)
	var status int
	regular := make(map[string][]string)
	var blockSize uint64
	for _, field := range frame.Fields {
		blockSize += uint64(field.Size())
		if strings.HasPrefix(field.Name, ":") {
			if field.Name != ":status" || status != 0 {
				return errors.New("response contains an invalid pseudo-header")
			}
			status, _ = strconv.Atoi(field.Value)
			if status < 100 || status > 599 {
				return errors.New("response has an invalid :status")
			}
			continue
		}
		regular[field.Name] = append(regular[field.Name], field.Value)
	}
	stream.headerBytes += blockSize
	if stream.headerBytes > MaxHeaderListBytes {
		stream.result.Error = fmt.Sprintf("response header list exceeds %d bytes", MaxHeaderListBytes)
		stream.done = true
		return c.framer.WriteRSTStream(id, http2.ErrCodeCancel)
	}
	if status != 0 {
		if stream.statusSeen {
			return fmt.Errorf("stream %d sent response headers twice", id)
		}
		if status < 200 {
			if frame.StreamEnded() {
				return fmt.Errorf("stream %d ended on informational response", id)
			}
			return nil
		}
		stream.statusSeen = true
		stream.result.Status = status
		stream.headers = regular
	} else {
		if !stream.statusSeen || stream.trailersSeen {
			return fmt.Errorf("stream %d sent trailers before response headers or more than once", id)
		}
		stream.trailersSeen = true
		stream.trailers = regular
	}
	if frame.StreamEnded() {
		stream.done = true
	}
	return nil
}

func (c *clientConn) handleData(frame *http2.DataFrame) error {
	id := frame.Header().StreamID
	stream := c.streams[id]
	if stream == nil || stream.done || !stream.statusSeen {
		return fmt.Errorf("data arrived on an inactive HTTP/2 stream %d", id)
	}
	flowBytes := int64(frame.Header().Length)
	if flowBytes > c.connRecvWindow || flowBytes > stream.recvWindow {
		return fmt.Errorf("peer exceeded the receive flow-control window on stream %d", id)
	}
	c.connRecvWindow -= flowBytes
	stream.recvWindow -= flowBytes
	data := frame.Data()
	remaining := MaxAggregateBodySize - c.responseBodyBytes
	keep := len(data)
	if keep > remaining {
		keep = remaining
		stream.result.BodyTruncated = true
		stream.done = true
		stream.body = append(stream.body, data[:keep]...)
		c.responseBodyBytes += keep
		for _, active := range c.streams {
			if !active.done {
				active.result.Error = "cancelled after the aggregate response limit was reached"
				active.done = true
			}
		}
		return errAggregateLimit
	}
	stream.body = append(stream.body, data[:keep]...)
	c.responseBodyBytes += keep
	if frame.StreamEnded() {
		stream.done = true
	}
	if flowBytes > 0 {
		if err := c.framer.WriteWindowUpdate(0, uint32(flowBytes)); err != nil { //nolint:gosec // G115: one DATA frame's flow-controlled length, below the 2^24 frame-size cap
			return fmt.Errorf("update connection receive window: %w", err)
		}
		c.connRecvWindow += flowBytes
		if !stream.done {
			if err := c.framer.WriteWindowUpdate(id, uint32(flowBytes)); err != nil { //nolint:gosec // G115: one DATA frame's flow-controlled length, below the 2^24 frame-size cap
				return fmt.Errorf("update stream receive window: %w", err)
			}
			stream.recvWindow += flowBytes
		}
	}
	return nil
}

func (c *clientConn) finish(result Result) Result {
	result.Streams = make([]StreamResult, len(c.order))
	for i, id := range c.order {
		stream := c.streams[id]
		stream.result.Headers = stream.headers
		stream.result.Trailers = stream.trailers
		if len(stream.body) > 0 {
			stream.result.BodyBase64 = base64.StdEncoding.EncodeToString(stream.body)
		}
		result.Streams[i] = stream.result
	}
	return result
}

func (c *clientConn) failActive(message string) {
	for _, stream := range c.streams {
		if !stream.done {
			stream.result.Error = message
			stream.done = true
		}
	}
}

func (c *clientConn) allDone() bool {
	for _, stream := range c.streams {
		if !stream.done {
			return false
		}
	}
	return true
}

func normalizeHeaders(headers []Header) (http.Header, uint64, error) {
	result := make(http.Header)
	var size uint64
	if len(headers) > MaxHeaderFields {
		return nil, 0, fmt.Errorf("at most %d fields are allowed", MaxHeaderFields)
	}
	for i, field := range headers {
		name := strings.ToLower(field.Name)
		if !validHeaderName(name) {
			return nil, 0, fmt.Errorf("field %d has an invalid name", i+1)
		}
		if name == "host" || name == "content-length" || name == "trailer" || name == "connection" ||
			name == "proxy-connection" || name == "keep-alive" || name == "transfer-encoding" || name == "upgrade" {
			return nil, 0, fmt.Errorf("%q is controlled by the HTTP/2 engine or forbidden by HTTP/2", name)
		}
		if name == "te" && !strings.EqualFold(strings.TrimSpace(field.Value), "trailers") {
			return nil, 0, errors.New("the HTTP/2 te field may only be trailers")
		}
		if !validHeaderValue(field.Value) {
			return nil, 0, fmt.Errorf("field %q contains a prohibited control character", name)
		}
		result.Add(name, field.Value)
		size += uint64(len(name) + len(field.Value) + 32)
		if size > MaxHeaderListBytes {
			return nil, 0, fmt.Errorf("field list exceeds %d bytes", MaxHeaderListBytes)
		}
	}
	return result, size, nil
}

func headerFields(headers http.Header) []hpack.HeaderField {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, strings.ToLower(key))
	}
	sort.Strings(keys)
	fields := make([]hpack.HeaderField, 0, len(headers))
	for _, key := range keys {
		for _, value := range headers[http.CanonicalHeaderKey(key)] {
			fields = append(fields, hpack.HeaderField{Name: key, Value: value})
		}
	}
	return fields
}

func targetAuthority(target string) (host string, err error) {
	if strings.TrimSpace(target) != target || target == "" {
		return "", errors.New("target must be host:port")
	}
	var port string
	host, port, err = net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", errors.New("target must be host:port (IPv6 addresses need brackets)")
	}
	if strings.Contains(host, "%") || strings.HasSuffix(host, ".") {
		return "", errors.New("target host must not contain a zone or trailing dot")
	}
	n, parseErr := strconv.Atoi(port)
	if parseErr != nil || n < 1 || n > 65535 {
		return "", errors.New("target port must be between 1 and 65535")
	}
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	if len(host) > 253 {
		return "", errors.New("target DNS name is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || !asciiAlnum(label[0]) || !asciiAlnum(label[len(label)-1]) {
			return "", errors.New("target host must be an IP address or ASCII DNS name")
		}
		for i := range label {
			c := label[i]
			if !asciiAlnum(c) && c != '-' {
				return "", errors.New("target host must be an IP address or ASCII DNS name")
			}
		}
	}
	return host, nil
}

func asciiAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func validToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := range s {
		c := s[i]
		if !(asciiAlnum(c) || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

func validHeaderName(name string) bool {
	if name == "" || strings.HasPrefix(name, ":") {
		return false
	}
	for i := range name {
		c := name[i]
		if !(asciiAlnum(c) || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

func validHeaderValue(value string) bool {
	for i := range value {
		c := value[i]
		if c == 0 || c == 127 || c < 32 && c != '\t' {
			return false
		}
	}
	return true
}
