package grpcwire

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// A message with a varint, a string, a nested message, both fixed widths
// and bytes that are neither text nor a message.
var sample = []byte{
	0x08, 0x96, 0x01, // 1: 150
	0x12, 0x07, 't', 'e', 's', 't', 'i', 'n', 'g', // 2: "testing"
	0x1a, 0x03, 0x08, 0x96, 0x01, // 3: {1: 150}
	0x21, 1, 0, 0, 0, 0, 0, 0, 0, // 4: fixed64 1
	0x2d, 2, 0, 0, 0, // 5: fixed32 2
	0x32, 0x02, 0xff, 0xff, // 6: bytes ff ff
	0x3a, 0x00, // 7: empty
}

func TestSplitAndAppend(t *testing.T) {
	t.Parallel()
	b := Append(nil, Frame{Data: []byte("one")})
	b = Append(b, Frame{Compressed: true, Data: []byte("two")})
	b = Append(b, Frame{Trailer: true, Data: []byte("grpc-status: 0\r\n")})
	frames, err := Split(b)
	if err != nil || len(frames) != 3 || string(frames[0].Data) != "one" || !frames[1].Compressed || !frames[2].Trailer {
		t.Fatalf("frames = %+v, %v", frames, err)
	}
	for _, cut := range [][]byte{b[:3], b[:len(b)-1]} {
		if _, err := Split(cut); !errors.Is(err, ErrTruncated) {
			t.Errorf("a cut %x = %v", cut, err)
		}
	}
	if frames, err := Split(nil); err != nil || frames != nil {
		t.Errorf("no body = %v, %v", frames, err)
	}
}

func TestText(t *testing.T) {
	t.Parallel()
	one, two := Append(nil, Frame{Data: []byte("a")}), Append(nil, Frame{Trailer: true, Data: []byte("grpc-status: 0\r\n")})
	// Each message encoded and padded on its own, then joined.
	text := append(append(EncodeText(one), '\n'), EncodeText(two)...)
	got, err := DecodeText(text)
	if err != nil || !bytes.Equal(got, append(one, two...)) {
		t.Fatalf("decoded %x, %v", got, err)
	}
	if _, err := DecodeText([]byte("abc")); err == nil {
		t.Error("a partial quantum decoded")
	}
	if _, err := DecodeText([]byte("ab!=")); err == nil {
		t.Error("a bad quantum decoded")
	}
}

func TestTrailersAndStatus(t *testing.T) {
	t.Parallel()
	h := ParseTrailers([]byte("grpc-status: 7\r\ngrpc-message: no%20access%2C sorry\r\nbad line\r\n: empty\nx-extra:  v \n"))
	if h.Get("Grpc-Status") != "7" || h.Get("X-Extra") != "v" || len(h) != 3 {
		t.Fatalf("trailers = %v", h)
	}
	code, msg, ok := Status(http.Header{}, http.Header{"Grpc-Status": {"x"}}, h)
	if !ok || code != 7 || msg != "no access, sorry" || CodeName(code) != "PERMISSION_DENIED" {
		t.Errorf("status = %d %q %v", code, msg, ok)
	}
	if code, msg, ok := Status(http.Header{"Grpc-Status": {"13"}, "Grpc-Message": {"bad %zz"}}); !ok || code != 13 || msg != "bad %zz" {
		t.Errorf("an undecodable message = %d %q %v", code, msg, ok)
	}
	if _, _, ok := Status(nil); ok {
		t.Error("a status from nothing")
	}
	if CodeName(-1) != "" || CodeName(17) != "" || CodeName(16) != "UNAUTHENTICATED" {
		t.Error("CodeName")
	}
}

func TestDecode(t *testing.T) {
	t.Parallel()
	fields, err := Decode(sample)
	if err != nil || len(fields) != 7 {
		t.Fatalf("fields = %+v, %v", fields, err)
	}
	u := func(i int) uint64 { return *fields[i].Uint }
	switch {
	case fields[0].Wire != "varint" || u(0) != 150:
		t.Errorf("varint = %+v", fields[0])
	case fields[1].Text == nil || *fields[1].Text != "testing":
		t.Errorf("string = %+v", fields[1])
	case len(fields[2].Message) != 1 || *fields[2].Message[0].Uint != 150:
		t.Errorf("message = %+v", fields[2])
	case fields[3].Wire != "i64" || u(3) != 1 || fields[4].Wire != "i32" || u(4) != 2:
		t.Errorf("fixed = %+v %+v", fields[3], fields[4])
	case !bytes.Equal(fields[5].Bytes, []byte{0xff, 0xff}):
		t.Errorf("bytes = %+v", fields[5])
	case fields[6].Text == nil || *fields[6].Text != "":
		t.Errorf("empty = %+v", fields[6])
	}
	if out, err := json.Marshal(fields[:1]); err != nil || string(out) != `[{"n":1,"wire":"varint","uint":150}]` {
		t.Errorf("json = %s, %v", out, err)
	}
	for name, bad := range map[string][]byte{
		"no tag":        {0x80},
		"field zero":    {0x00, 0x01},
		"a group":       {0x0b},
		"short varint":  {0x08, 0x80},
		"short fixed64": {0x09, 1, 2},
		"short fixed32": {0x0d, 1},
		"short length":  {0x0a, 0x05, 'a'},
		"huge number":   {0xf8, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00},
	} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("%s decoded", name)
		}
	}
}

func TestDecodeLimits(t *testing.T) {
	t.Parallel()
	// Nested past the depth limit: the deepest levels are kept as bytes.
	deep := []byte{0x08, 0x01}
	for range MaxDepth + 2 {
		deep = append([]byte{0x0a, byte(len(deep))}, deep...)
	}
	fields, err := Decode(deep)
	if err != nil {
		t.Fatal(err)
	}
	depth := 0
	for f := fields; len(f) == 1 && f[0].Message != nil; f = f[0].Message {
		depth++
	}
	if depth != MaxDepth-1 {
		t.Errorf("read %d levels deep", depth)
	}
	many := bytes.Repeat([]byte{0x08, 0x01}, MaxFields+1)
	if _, err := Decode(many); err == nil {
		t.Error("read more than MaxFields fields")
	}
}

func grpcHeaders(ct string, kv ...string) http.Header {
	h := http.Header{"Content-Type": {ct}}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func TestReadCall(t *testing.T) {
	t.Parallel()
	req := Message{Headers: grpcHeaders("application/grpc"), Body: Append(nil, Frame{Data: sample})}
	resp := Message{Headers: grpcHeaders("application/grpc+proto"), Body: Append(nil, Frame{Data: []byte{0x08, 0x01}}),
		Trailers: http.Header{"Grpc-Status": {"0"}}}
	c := ReadCall("/pkg.v1.Svc/Get", req, resp)
	if c == nil || c.Service != "pkg.v1.Svc" || c.Method != "Get" || c.Web || c.Status == nil || *c.Status != 0 || c.StatusName != "OK" {
		t.Fatalf("call = %+v", c)
	}
	if len(c.Request) != 1 || len(c.Request[0].Fields) != 7 || len(c.Response) != 1 || len(c.Notes) != 0 {
		t.Errorf("frames = %+v / %+v, notes %v", c.Request, c.Response, c.Notes)
	}
	if ReadCall("/x", Message{Headers: grpcHeaders("text/html")}, Message{Headers: http.Header{}}) != nil {
		t.Error("a call from plain HTTP")
	}
	if c := ReadCall("no-method", Message{Headers: grpcHeaders("application/grpc")}, Message{}); c.Service != "" || c.Status != nil {
		t.Errorf("a call to no method = %+v", c)
	}
}

func TestReadCallWeb(t *testing.T) {
	t.Parallel()
	body := Append(nil, Frame{Data: []byte{0x08, 0x02}})
	body = Append(body, Frame{Trailer: true, Data: []byte("grpc-status: 16\r\ngrpc-message: who are you\r\n")})
	for _, ct := range []string{"application/grpc-web+proto", "application/grpc-web-text"} {
		b := body
		if strings.Contains(ct, "text") {
			b = EncodeText(body)
		}
		c := ReadCall("/pkg.Svc/M", Message{Headers: grpcHeaders(ct)}, Message{Headers: grpcHeaders(ct), Body: b})
		if c == nil || !c.Web || c.Status == nil || *c.Status != 16 || c.Message != "who are you" || len(c.Response) != 2 ||
			c.Response[1].Trailers.Get("Grpc-Status") != "16" {
			t.Errorf("%s: call = %+v", ct, c)
		}
	}
	bad := ReadCall("/pkg.Svc/M", Message{Headers: grpcHeaders("application/grpc-web-text"), Body: []byte("!!!")}, Message{})
	if len(bad.Notes) != 1 || !strings.Contains(bad.Notes[0], "not gRPC-Web text") {
		t.Errorf("notes = %v", bad.Notes)
	}
	// A text body kept only in part is read up to its last whole quantum.
	text := EncodeText(body)
	part := ReadCall("/pkg.Svc/M", Message{}, Message{Headers: grpcHeaders("application/grpc-web-text"), Body: text[:len(text)-2], Truncated: true})
	if len(part.Response) != 1 || len(part.Notes) != 1 || !strings.Contains(part.Notes[0], "kept only in part") {
		t.Errorf("a cut text body = %+v", part)
	}
}

func TestReadCallFrames(t *testing.T) {
	t.Parallel()
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(sample)
	_ = zw.Close()
	gz := grpcHeaders("application/grpc", "Grpc-Encoding", "gzip")
	c := ReadCall("/p.S/M", Message{Headers: gz, Body: Append(nil, Frame{Compressed: true, Data: zipped.Bytes()})}, Message{})
	if len(c.Request) != 1 || len(c.Request[0].Fields) != 7 || !c.Request[0].Compressed {
		t.Errorf("gzip = %+v", c.Request)
	}
	c = ReadCall("/p.S/M", Message{Headers: gz, Body: Append(nil, Frame{Compressed: true, Data: []byte("not gzip")})}, Message{})
	if !strings.HasPrefix(c.Request[0].Undecoded, "gzip:") {
		t.Errorf("bad gzip = %+v", c.Request)
	}
	for enc, want := range map[string]string{"snappy": "compressed with snappy", "": "no grpc-encoding named"} {
		c = ReadCall("/p.S/M", Message{Headers: grpcHeaders("application/grpc", "Grpc-Encoding", enc),
			Body: Append(nil, Frame{Compressed: true, Data: []byte("x")})}, Message{})
		if !strings.Contains(c.Request[0].Undecoded, want) {
			t.Errorf("%q: %+v", enc, c.Request)
		}
	}
	c = ReadCall("/p.S/M", Message{Headers: grpcHeaders("application/grpc"), Body: Append(nil, Frame{Data: []byte{0x0b}})}, Message{})
	if c.Request[0].Undecoded == "" {
		t.Errorf("an unreadable message = %+v", c.Request)
	}
	cut := Append(nil, Frame{Data: []byte("abc")})
	c = ReadCall("/p.S/M", Message{Headers: grpcHeaders("application/grpc"), Body: cut[:6]}, Message{})
	if len(c.Notes) != 1 || !strings.Contains(c.Notes[0], "last frame is cut short") {
		t.Errorf("a malformed body = %v", c.Notes)
	}
	many := bytes.Repeat(Append(nil, Frame{Data: []byte{0x08, 0x01}}), MaxFrames+1)
	c = ReadCall("/p.S/M", Message{Headers: grpcHeaders("application/grpc"), Body: many}, Message{})
	if len(c.Request) != MaxFrames || len(c.Notes) != 1 {
		t.Errorf("%d frames read, notes %v", len(c.Request), c.Notes)
	}
	// The field budget is the call's, not each frame's.
	big := Append(nil, Frame{Data: bytes.Repeat([]byte{0x08, 0x01}, MaxFields)})
	c = ReadCall("/p.S/M", Message{Headers: grpcHeaders("application/grpc"), Body: append(big, Append(nil, Frame{Data: []byte{0x08, 0x01}})...)}, Message{})
	if len(c.Request) != 2 || !strings.HasPrefix(c.Request[1].Undecoded, "not read") {
		t.Errorf("past the budget = %+v", c.Request[1])
	}
}

func TestInflateLimit(t *testing.T) {
	t.Parallel()
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(make([]byte, maxInflate+1))
	_ = zw.Close()
	if _, err := inflate(zipped.Bytes()); err == nil || !strings.Contains(err.Error(), "inflates past") {
		t.Errorf("a bomb = %v", err)
	}
	zipped.Truncate(zipped.Len() - 4)
	if _, err := inflate(zipped.Bytes()); err == nil {
		t.Error("a cut stream inflated")
	}
}

func FuzzSplit(f *testing.F) {
	f.Add(Append(Append(nil, Frame{Data: sample}), Frame{Trailer: true, Data: []byte("grpc-status: 0")}))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		frames, err := Split(b)
		var again []byte
		for _, fr := range frames {
			again = Append(again, fr)
		}
		if err == nil && !bytes.Equal(again, normalise(b)) {
			t.Fatalf("split %x and joined %x", b, again)
		}
	})
}

// normalise keeps only the flags Split reads.
func normalise(b []byte) []byte {
	out := bytes.Clone(b)
	for i := 0; i+headerLen <= len(out); {
		out[i] &= flagCompressed | flagTrailer
		n := int(uint32(out[i+1])<<24 | uint32(out[i+2])<<16 | uint32(out[i+3])<<8 | uint32(out[i+4]))
		i += headerLen + n
	}
	return out
}

func FuzzDecode(f *testing.F) {
	f.Add(sample)
	f.Add([]byte{0x0a, 0x03, 0x0a, 0x01, 0x08})
	f.Fuzz(func(t *testing.T, b []byte) {
		fields, err := Decode(b)
		if err == nil {
			if _, err := json.Marshal(fields); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzReadCall(f *testing.F) {
	f.Add(Append(nil, Frame{Data: sample}), "application/grpc-web")
	f.Add(EncodeText(Append(nil, Frame{Trailer: true, Data: []byte("grpc-status: 1")})), "application/grpc-web-text")
	f.Fuzz(func(t *testing.T, body []byte, ct string) {
		h := http.Header{"Content-Type": {ct}}
		if c := ReadCall("/a.B/C", Message{Headers: h, Body: body}, Message{Headers: h, Body: body, Truncated: true}); c != nil {
			if _, err := json.Marshal(c); err != nil {
				t.Fatal(err)
			}
		}
	})
}
