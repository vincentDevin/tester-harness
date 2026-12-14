package h2engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The published fingerprint is what the engine writes on the wire: it is
// recomputed here from the bytes of a real preface and request, so a change
// to the engine's settings or header order fails this test until the opsec
// profile's signature is changed with it.
func TestClientFingerprintIsWhatTheEngineSends(t *testing.T) {
	t.Parallel()
	c, wire := newFrameClient(t, nil)
	if err := c.prefaceAndSettings(); err != nil {
		t.Fatal(err)
	}
	if err := c.writeRequestHeaders(1, Request{Method: "GET", Target: "api.example.com:443", Path: "/"}, true); err != nil {
		t.Fatal(err)
	}
	data := wire.output.Bytes()
	if !bytes.HasPrefix(data, []byte(clientPreface)) {
		t.Fatal("no client preface")
	}
	fr := http2.NewFramer(nil, bytes.NewReader(data[len(clientPreface):]))
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var settings, order []string
	windowUpdate, priority := uint32(0), 0
	for {
		f, err := fr.ReadFrame()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			_ = f.ForeachSetting(func(s http2.Setting) error {
				settings = append(settings, fmt.Sprintf("%d:%d", s.ID, s.Val))
				return nil
			})
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				windowUpdate = f.Increment
			}
		case *http2.PriorityFrame:
			priority++
		case *http2.MetaHeadersFrame:
			for _, p := range f.PseudoFields() {
				order = append(order, p.Name[1:2])
			}
		}
	}
	got := fmt.Sprintf("%s|%d|%d|%s", strings.Join(settings, ";"), windowUpdate, priority, strings.Join(order, ","))
	if got != ClientFingerprint() {
		t.Errorf("on the wire %q, published %q", got, ClientFingerprint())
	}
	if ClientFingerprint() != "1:4096;6:65536|0|0|m,s,a,p" {
		t.Errorf("fingerprint = %q", ClientFingerprint())
	}
}
