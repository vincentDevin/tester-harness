package capture

import (
	"net/http"
	"testing"
)

func TestMaskCredentials(t *testing.T) {
	t.Parallel()
	h := http.Header{
		"Authorization": {"Bearer a"}, "Proxy-Authorization": {"Basic b"},
		"Cookie": {"s=1", "t=2"}, "Set-Cookie": {"u=3"}, "Accept": {"*/*"},
	}
	got := MaskCredentials(h)
	for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"} {
		for _, v := range got.Values(k) {
			if v != "[masked]" {
				t.Errorf("%s kept %q", k, v)
			}
		}
	}
	if len(got.Values("Cookie")) != 2 || got.Get("Accept") != "*/*" {
		t.Errorf("masked = %v", got)
	}
	if h.Get("Authorization") != "Bearer a" {
		t.Error("the original headers were changed")
	}
	if MaskCredentials(nil) != nil {
		t.Error("no headers became some")
	}
}

func TestParseExchanges(t *testing.T) {
	t.Parallel()
	got, err := ParseExchanges([]byte("{\"id\":\"a\",\"host\":\"h\"}\n\n  \n{\"id\":\"b\",\"tunnelled\":true}"))
	if err != nil || len(got) != 2 || got[0].Host != "h" || !got[1].Tunnelled {
		t.Fatalf("parsed %+v, %v", got, err)
	}
	if got, err := ParseExchanges(nil); err != nil || got != nil {
		t.Errorf("nothing drained = %v, %v", got, err)
	}
	got, err = ParseExchanges([]byte("{\"id\":\"a\"}\nnot json\n{\"id\":\"c\"}\n"))
	if err == nil || len(got) != 1 || got[0].ID != "a" {
		t.Errorf("a malformed line = %+v, %v: what came before it is kept", got, err)
	}
}
