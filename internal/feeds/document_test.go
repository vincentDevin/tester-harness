package feeds

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/cve"
)

func TestDefaultDocSources(t *testing.T) {
	if len(DefaultDocSources) != 2 {
		t.Fatalf("DefaultDocSources = %d, want 2", len(DefaultDocSources))
	}
	for _, s := range DefaultDocSources {
		if s.Format != FormatDocument || !strings.HasPrefix(s.URL, "https://www.cisa.gov/") {
			t.Errorf("doc source %+v, want an https cisa.gov document", s)
		}
	}
}

func TestDocumentTextExtractsTitleAndText(t *testing.T) {
	body := `<!DOCTYPE html>
<html><head><title>Advisory &amp; Notes</title>
<style>body{color:red}</style>
<script>alert("x")</script>
</head><body>
<!-- secret comment -->
<h1 onclick="evil()">Heading</h1>
<p class="x">Hello <a href="javascript:alert(1)">world</a></p>
<div>Line one</div><div>Line two</div>
<noscript>noscript text</noscript>
<svg><text>svg text</text></svg>
<template>template text</template>
<iframe src="x">iframe text</iframe>
<object data="x">object text</object>
<embed src="x">
<canvas>canvas text</canvas>
<math>math text</math>
<ul><li>one</li><li>two</li></ul>
</span>
</body></html>`

	title, text, err := DocumentText([]byte(body))
	if err != nil {
		t.Fatalf("DocumentText = %v", err)
	}
	if title != "Advisory & Notes" {
		t.Errorf("title = %q, want the title element's text", title)
	}
	if want := "Heading\nHello world\nLine one\nLine two\none\ntwo"; text != want {
		t.Errorf("text = %q, want %q", text, want)
	}
	for _, dropped := range []string{
		"alert", "color:red", "secret comment", "noscript text", "svg text",
		"template text", "iframe text", "object text", "canvas text", "math text",
		"javascript:", "onclick", "evil()",
	} {
		if strings.Contains(text, dropped) || strings.Contains(title, dropped) {
			t.Errorf("extracted text kept %q: %q / %q", dropped, title, text)
		}
	}
}

func TestDocumentTextNestedSkipSubtree(t *testing.T) {
	body := `<div>before<script><div>inside<script>x</script></div></script>after</div>`
	_, text, err := DocumentText([]byte(body))
	if err != nil {
		t.Fatalf("DocumentText = %v", err)
	}
	if strings.Contains(text, "inside") || strings.Contains(text, "x") {
		t.Errorf("nested script content leaked: %q", text)
	}
	if text != "before\nafter" {
		t.Errorf("text = %q, want the surrounding text", text)
	}
}

func TestDocumentTextCollapsesWhitespace(t *testing.T) {
	_, text, err := DocumentText([]byte("<div>  a   b  </div><div>c</div>"))
	if err != nil {
		t.Fatalf("DocumentText = %v", err)
	}
	if text != "a b\nc" {
		t.Errorf("text = %q, want collapsed spaces and a block newline", text)
	}

	// Runs of blank lines collapse to at most one.
	_, text, err = DocumentText([]byte("<div>a\n\n\nb</div>"))
	if err != nil {
		t.Fatalf("DocumentText = %v", err)
	}
	if text != "a\n\nb" {
		t.Errorf("text = %q, want one blank line", text)
	}
}

func TestDocumentTextTitleOnlyErrors(t *testing.T) {
	if _, _, err := DocumentText([]byte(`<html><head><title>Only</title></head></html>`)); err == nil {
		t.Error("a title alone is not body text and must error")
	}
}

func TestDocumentTextCapsTitle(t *testing.T) {
	long := strings.Repeat("x", maxDocTitleRunes+50)
	title, text, err := DocumentText([]byte(`<html><head><title>` + long + `</title></head><body>body</body></html>`))
	if err != nil {
		t.Fatalf("DocumentText = %v", err)
	}
	if got := len([]rune(title)); got != maxDocTitleRunes {
		t.Errorf("title runes = %d, want the %d-rune cap", got, maxDocTitleRunes)
	}
	if text != "body" {
		t.Errorf("text = %q, want the body unchanged", text)
	}
}

func TestDocumentTextErrors(t *testing.T) {
	if _, _, err := DocumentText(nil); err == nil {
		t.Error("empty input must error on no text content")
	}
	if _, _, err := DocumentText([]byte(`<html><script>var x = 1</script></html>`)); err == nil {
		t.Error("an input with only script content must error on no text content")
	}
	over := `<p>` + strings.Repeat("a", DefaultMaxDocText+1) + `</p>`
	if _, _, err := DocumentText([]byte(over)); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("oversize input = %v, want the text cap", err)
	}
}

func TestPullDocument(t *testing.T) {
	const body = `<html><head><title>Advisory</title></head><body><p>body text</p></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "doc-test", Format: FormatDocument, URL: srv.URL})
	if f.Error != "" || f.Records != 1 || f.Ignored != 0 {
		t.Fatalf("pull = %+v, want one changed page", f)
	}
	if f.Source != "doc-test" || f.Format != FormatDocument || f.URL != srv.URL {
		t.Errorf("fetch provenance = %+v", f)
	}
	if f.SHA256 != shaOf([]byte(body)) {
		t.Error("fetch digest must be the body's sha256")
	}
	if len(sink.docs) != 1 || sink.docs[0].Title != "Advisory" || !strings.Contains(sink.docs[0].Text, "body text") {
		t.Fatalf("docs = %+v, want the extracted page", sink.docs)
	}
	p := sink.docProv[0]
	if p.Source != "doc-test" || p.URL != srv.URL || p.SHA256 != shaOf([]byte(body)) || p.FetchedAt.IsZero() {
		t.Errorf("doc provenance = %+v", p)
	}

	// The same page again is an unchanged pull: no record, one ignored.
	again := w.Pull(context.Background(), Source{Name: "doc-test", Format: FormatDocument, URL: srv.URL})
	if again.Error != "" || again.Records != 0 || again.Ignored != 1 {
		t.Errorf("second pull = %+v, want one ignored page", again)
	}
	if len(sink.fetches) != 2 || sink.fetches[0].Records != 1 || sink.fetches[1].Ignored != 1 {
		t.Errorf("recorded fetches = %+v", sink.fetches)
	}
}

func TestPullDocumentFailures(t *testing.T) {
	t.Run("http 500", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)
		sink := &fakeSink{}
		f := newWorker(srv, sink, 0).Pull(context.Background(), Source{Name: "doc", Format: FormatDocument, URL: srv.URL})
		if !strings.Contains(f.Error, "500") || f.Records != 0 {
			t.Errorf("pull = %+v, want the 500 recorded", f)
		}
		if len(sink.docs) != 0 || len(sink.fetches) != 1 || sink.fetches[0].Error == "" {
			t.Errorf("a failed fetch must be recorded, not stored: %+v", sink.fetches)
		}
	})

	t.Run("non-https", func(t *testing.T) {
		sink := &fakeSink{}
		w := New(&http.Client{Transport: httpsOnlyTransport{}}, sink, 0, zap.NewNop())
		f := w.Pull(context.Background(), Source{Name: "doc", Format: FormatDocument, URL: "http://www.cisa.gov/x"})
		if !strings.Contains(f.Error, "https") || f.Records != 0 {
			t.Errorf("pull = %+v, want the https refusal recorded", f)
		}
		if len(sink.docs) != 0 || len(sink.fetches) != 1 {
			t.Errorf("a refused fetch must be recorded: %+v", sink.fetches)
		}
	})

	t.Run("parse failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html><script>var x = 1</script></html>`))
		}))
		t.Cleanup(srv.Close)
		sink := &fakeSink{}
		f := newWorker(srv, sink, 0).Pull(context.Background(), Source{Name: "doc", Format: FormatDocument, URL: srv.URL})
		if !strings.Contains(f.Error, "no text content") || f.Records != 0 {
			t.Errorf("pull = %+v, want the parse error recorded", f)
		}
		if len(sink.docs) != 0 || len(sink.fetches) != 1 || sink.fetches[0].Error == "" {
			t.Errorf("a parse failure must be recorded, not stored: %+v", sink.fetches)
		}
	})

	t.Run("sink failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html><body>text</body></html>`))
		}))
		t.Cleanup(srv.Close)
		sink := &fakeSink{putDocErr: errors.New("store down")}
		f := newWorker(srv, sink, 0).Pull(context.Background(), Source{Name: "doc", Format: FormatDocument, URL: srv.URL})
		if !strings.Contains(f.Error, "store down") || f.Records != 0 {
			t.Errorf("pull = %+v, want the store error", f)
		}
	})
}

// httpsOnlyTransport stands in for the egress governor's https-only feed
// policy without touching the network.
type httpsOnlyTransport struct{}

func (httpsOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, errors.New("feeds are fetched over https only")
	}
	return nil, errors.New("unexpected https request")
}

func TestWithDocsAppendsAndPullAllPullsBoth(t *testing.T) {
	const kev = `{"title":"KEV","dateReleased":"2026-12-01T00:00:00.000Z","vulnerabilities":[{"cveID":"CVE-2026-70001","dateAdded":"2026-11-01"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/doc" {
			_, _ = w.Write([]byte(`<html><head><title>Doc</title></head><body>page</body></html>`))
			return
		}
		_, _ = w.Write([]byte(kev))
	}))
	t.Cleanup(srv.Close)

	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)
	if got := len(w.docs); got != 0 {
		t.Fatalf("docs = %d, want none until the caller adds them", got)
	}
	docs := append([]Source(nil), DefaultDocSources...)
	docs = append(docs, Source{Name: "doc-extra", Format: FormatDocument, URL: srv.URL + "/doc"})
	w = w.WithDocs(docs)
	if got := len(w.docs); got != len(docs) || w.docs[got-1].Name != "doc-extra" {
		t.Fatalf("WithDocs docs = %+v, want the defaults plus the extra", w.docs)
	}

	w.sources = []Source{{Name: "kev", Format: cve.FormatKEV, URL: srv.URL + "/kev"}}
	w.docs = []Source{{Name: "doc-extra", Format: FormatDocument, URL: srv.URL + "/doc"}}
	w.pullAll(context.Background())

	if len(sink.kev) != 1 || len(sink.docs) != 1 {
		t.Errorf("pullAll imported %d kev, %d docs; want one of each", len(sink.kev), len(sink.docs))
	}
	if len(sink.fetches) != 2 || sink.fetches[0].Format != cve.FormatKEV || sink.fetches[1].Format != FormatDocument {
		t.Errorf("pullAll fetches = %+v, want CVE then document", sink.fetches)
	}
}
