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

func TestFingerprintProfilesAreDistinct(t *testing.T) {
	if got := ClientFingerprint(); got != "1:4096;6:65536|0|0|m,s,a,p" {
		t.Fatalf("default fingerprint changed: %q", got)
	}
	seen := map[string]bool{ClientFingerprint(): true}
	for _, p := range []string{"h2-a", "h2-b", "h2-c"} {
		fp := ClientFingerprintFor(p)
		if fp == "" || seen[fp] {
			t.Errorf("profile %q fingerprint = %q (duplicate or empty)", p, fp)
		}
		seen[fp] = true
	}
	if ClientFingerprintFor("unknown") != ClientFingerprint() || ClientFingerprintFor("default") != ClientFingerprint() {
		t.Error("unknown or default profile must fall back to the default fingerprint")
	}
	t.Setenv(envH2Profile, "h2-b")
	if got := ClientFingerprintFor(""); got != ClientFingerprintFor("h2-b") {
		t.Errorf("empty profile ignored env: %q", got)
	}
	if got := fingerprintProfileFor("").name; got != "h2-b" {
		t.Errorf("fingerprintProfileFor('') = %q", got)
	}
}

func TestEngineSendsSelectedProfileAndHeaderOrder(t *testing.T) {
	for _, profile := range []string{"h2-a", "h2-b", "h2-c"} {
		c, wire := newFrameClient(t, nil)
		c.profile = fingerprintProfileFor(profile)
		if err := c.prefaceAndSettings(); err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		hdr := []Header{
			{Name: "user-agent", Value: "ua"},
			{Name: "accept", Value: "*/*"},
			{Name: "x-extra", Value: "1"},
		}
		if err := c.writeRequestHeaders(1, Request{Method: "GET", Target: "api.example.com:443", Path: "/", Headers: hdr}, true); err != nil {
			t.Fatalf("%s headers: %v", profile, err)
		}
		data := wire.output.Bytes()
		fr := http2.NewFramer(nil, bytes.NewReader(data[len(clientPreface):]))
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		var settings, order, regular []string
		var windowUpdate uint32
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
			case *http2.MetaHeadersFrame:
				for _, p := range f.PseudoFields() {
					order = append(order, p.Name[1:2])
				}
				for _, fld := range f.Fields {
					if !strings.HasPrefix(fld.Name, ":") {
						regular = append(regular, fld.Name)
					}
				}
			}
		}
		got := fmt.Sprintf("%s|%d|0|%s", strings.Join(settings, ";"), windowUpdate, strings.Join(order, ","))
		if got != ClientFingerprintFor(profile) {
			t.Errorf("%s on-wire fingerprint = %q, published %q", profile, got, ClientFingerprintFor(profile))
		}
		if len(regular) != 3 {
			t.Errorf("%s regular headers = %v", profile, regular)
		}
	}
}

func TestHeaderOrderEnvOverride(t *testing.T) {
	t.Setenv(envHeaderOrder, "x-extra,user-agent,accept")
	c, wire := newFrameClient(t, nil)
	if err := c.prefaceAndSettings(); err != nil {
		t.Fatal(err)
	}
	if err := c.writeRequestHeaders(1, Request{Method: "GET", Target: "api.example.com:443", Path: "/", Headers: []Header{
		{Name: "accept", Value: "a"}, {Name: "user-agent", Value: "u"}, {Name: "x-extra", Value: "x"},
	}}, true); err != nil {
		t.Fatal(err)
	}
	data := wire.output.Bytes()
	fr := http2.NewFramer(nil, bytes.NewReader(data[len(clientPreface):]))
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var regular []string
	for {
		f, err := fr.ReadFrame()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if f, ok := f.(*http2.MetaHeadersFrame); ok {
			for _, fld := range f.Fields {
				if !strings.HasPrefix(fld.Name, ":") {
					regular = append(regular, fld.Name)
				}
			}
		}
	}
	if strings.Join(regular, ",") != "x-extra,user-agent,accept" {
		t.Errorf("regular header order = %v, want env override order", regular)
	}
}

func TestEffectiveProfileFillsPartials(t *testing.T) {
	partial := clientConn{}
	if p := partial.effectiveProfile(); p.name != "default" || len(p.settings) == 0 || len(p.pseudoOrder) == 0 || len(p.headerOrder) == 0 {
		t.Errorf("zero profile = %+v", p)
	}
	withSettings := clientConn{profile: fingerprintProfile{name: "h2-a", settings: defaultProfile.settings}}
	if p := withSettings.effectiveProfile(); len(p.pseudoOrder) == 0 || len(p.headerOrder) == 0 {
		t.Errorf("partial profile = %+v", p)
	}
	withPseudo := clientConn{profile: fingerprintProfile{name: "h2-a", settings: defaultProfile.settings, pseudoOrder: defaultProfile.pseudoOrder}}
	if p := withPseudo.effectiveProfile(); len(p.headerOrder) == 0 {
		t.Errorf("missing header order = %+v", p)
	}
}
