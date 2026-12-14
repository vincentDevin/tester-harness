package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeBotToken stands in for a Telegram bot token; it is not one.
const fakeBotToken = "aaaa-bbbb-aaaa-bbbb"

// A Telegram target is the operator's: it names its chat in options and its
// bot token as the secret, neither of which an update that omits them loses,
// and the token is never returned.
func TestAlertTargetOptions(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()
	create := func(body string) (int, map[string]any) {
		t.Helper()
		rec := call(h, http.MethodPost, "/api/alerts", body)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	for name, c := range map[string]struct {
		body, mention string
	}{
		"no chat":       {`{"name":"tg","url":"https://api.telegram.example.com","format":"telegram","secret":"` + fakeBotToken + `"}`, "needs the chat_id"},
		"no bot token":  {`{"name":"tg","url":"https://api.telegram.example.com","format":"telegram","options":{"chat_id":"42"}}`, "bot token"},
		"a bad option":  {`{"name":"hook","url":"https://hooks.example.com/a","options":{"min_priority":"urgent"}}`, "act, attend or track"},
		"a chat on web": {`{"name":"hook","url":"https://hooks.example.com/a","options":{"chat_id":"42"}}`, "a telegram target's chat"},
		"mail, no password": {`{"name":"mail","url":"smtps://mail.example.com","options":{"to":"oncall@example.com","from":"h@example.com","username":"h"}}`,
			"needs its password"},
		"mail, no sender": {`{"name":"mail","url":"smtps://mail.example.com","options":{"to":"oncall@example.com"}}`, "needs to and from"},
	} {
		if code, out := create(c.body); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), c.mention) {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}

	code, tg := create(`{"name":"tg","url":"https://api.telegram.example.com","format":"telegram","enabled":true,` +
		`"secret":"` + fakeBotToken + `","options":{"chat_id":-1001234567890,"min_priority":"attend"}}`)
	if code != http.StatusCreated || tg["has_secret"] != true {
		t.Fatalf("create = %d %v", code, tg)
	}
	opts, _ := tg["options"].(map[string]any)
	if opts["chat_id"] != "-1001234567890" || opts["min_priority"] != "attend" {
		t.Errorf("options = %v", tg["options"])
	}
	id := tg["id"].(string)

	// An update that omits the secret and the options keeps both.
	if rec := call(h, http.MethodPut, "/api/alerts/"+id, `{"name":"tg renamed","url":"https://api.telegram.example.com","format":"telegram","enabled":true}`); rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}
	list := call(h, http.MethodGet, "/api/alerts", "")
	if body := list.Body.String(); !strings.Contains(body, `"chat_id":"-1001234567890"`) || !strings.Contains(body, "tg renamed") ||
		strings.Contains(body, fakeBotToken) {
		t.Errorf("list = %s", body)
	}
	// Empty options clear them; for a telegram target that is refused.
	if rec := call(h, http.MethodPut, "/api/alerts/"+id, `{"name":"tg","url":"https://api.telegram.example.com","format":"telegram","options":{}}`); rec.Code != http.StatusBadRequest {
		t.Errorf("clearing a telegram target's chat = %d %s", rec.Code, rec.Body)
	}
	if code, mail := create(`{"name":"mail","url":"smtps://mail.example.com","secret":"` + fakeBotToken + `",` +
		`"options":{"to":"oncall@example.com, security@example.com","from":"Harness <h@example.com>","username":"h"}}`); code != http.StatusCreated ||
		strings.Contains(fmtJSON(mail), fakeBotToken) || !strings.Contains(fmtJSON(mail), `"to":["oncall@example.com","security@example.com"]`) {
		t.Errorf("an email target = %d %v", code, mail)
	}
	_, hook := create(`{"name":"hook","url":"https://hooks.example.com/a","options":{"min_priority":"act"}}`)
	if rec := call(h, http.MethodPut, "/api/alerts/"+hook["id"].(string), `{"name":"hook","url":"https://hooks.example.com/a","options":{}}`); rec.Code != http.StatusOK {
		t.Errorf("clearing options = %d %s", rec.Code, rec.Body)
	}
	for _, it := range mustOK[items](t, h, "/api/alerts").Items {
		if it["id"] == hook["id"] && len(it["options"].(map[string]any)) != 0 {
			t.Errorf("cleared options = %v", it["options"])
		}
	}
	if rec := call(h, http.MethodPut, "/api/alerts/no-such-target", `{"name":"x","url":"https://hooks.example.com/a"}`); rec.Code != http.StatusNotFound {
		t.Errorf("updating no target = %d", rec.Code)
	}
}

func fmtJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A target's private CA is stored with it, and the API names its
// certificates without ever returning the PEM; a bundle that is not a CA's is
// refused with the reason.
func TestAlertTargetCA(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Private CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	body, _ := json.Marshal(map[string]any{"name": "siem", "url": "syslog+tls://192.0.2.5:6514", "options": map[string]any{"tls_ca_pem": ca}})
	rec := call(h, http.MethodPost, "/api/alerts", string(body))
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") ||
		!strings.Contains(rec.Body.String(), `"subject":"CN=Example Private CA"`) {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if list := call(h, http.MethodGet, "/api/alerts", ""); strings.Contains(list.Body.String(), "BEGIN CERTIFICATE") ||
		!strings.Contains(list.Body.String(), `"tls_ca":[{"subject":"CN=Example Private CA"`) {
		t.Errorf("list = %s", list.Body)
	}
	for name, opts := range map[string]map[string]any{
		"not a certificate": {"tls_ca_pem": "a private key"},
		"plain syslog":      {"tls_ca_pem": ca},
	} {
		url := "syslog+tls://192.0.2.5:6514"
		if name == "plain syslog" {
			url = "syslog+udp://192.0.2.5:514"
		}
		body, _ := json.Marshal(map[string]any{"name": "siem", "url": url, "options": opts})
		if rec := call(h, http.MethodPost, "/api/alerts", string(body)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "tls_ca_pem") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}
