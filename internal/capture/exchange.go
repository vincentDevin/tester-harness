package capture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Exchange is one HTTP exchange through the proxy, as it is recorded. A
// tunnelled exchange carries the host, the bytes both ways and the timing
// only. Bodies are kept up to the proxy's cap; credential headers are masked.
//
// Protocol is the client's, HTTP/1.1 or HTTP/2.0. Each HTTP/2 stream is an
// exchange of its own; ConnID is shared by the exchanges of one connection
// the proxy took over, so streams multiplexed on it can be grouped.
type Exchange struct {
	ID                string      `json:"id"`
	StartedAt         time.Time   `json:"started_at"`
	DurationMS        int64       `json:"duration_ms"`
	Host              string      `json:"host"`
	Protocol          string      `json:"protocol,omitempty"`
	ConnID            string      `json:"conn_id,omitempty"`
	Method            string      `json:"method,omitempty"`
	URL               string      `json:"url,omitempty"`
	Status            int         `json:"status,omitempty"`
	RequestHeaders    http.Header `json:"request_headers,omitempty"`
	RequestBody       []byte      `json:"request_body,omitempty"`
	RequestTruncated  bool        `json:"request_truncated,omitempty"`
	RequestTrailers   http.Header `json:"request_trailers,omitempty"`
	ResponseHeaders   http.Header `json:"response_headers,omitempty"`
	ResponseBody      []byte      `json:"response_body,omitempty"`
	ResponseTruncated bool        `json:"response_truncated,omitempty"`
	ResponseTrailers  http.Header `json:"response_trailers,omitempty"`
	TLS               *TLSSummary `json:"tls,omitempty"`
	Tunnelled         bool        `json:"tunnelled,omitempty"`
	Bytes             int64       `json:"bytes,omitempty"`
	Error             string      `json:"error,omitempty"`
}

// TLSSummary is what the target presented. Verified says whether its
// certificate chains to the system roots for its name: the proxy accepts it
// either way, as the tool chose to.
type TLSSummary struct {
	Version  string `json:"version"`
	Cipher   string `json:"cipher"`
	Subject  string `json:"subject,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	Verified bool   `json:"verified"`
}

// credentialHeaders are masked wherever an exchange is recorded.
var credentialHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"}

// MaskCredentials returns a copy of h with every credential header's values
// masked, so a recorded exchange never carries them.
func MaskCredentials(h http.Header) http.Header {
	c := h.Clone()
	for _, k := range credentialHeaders {
		vs := c.Values(k)
		for i := range vs {
			vs[i] = "[masked]"
		}
	}
	return c
}

// ParseExchanges reads exchanges written one JSON object per line, as a
// spool drains them.
func ParseExchanges(data []byte) ([]Exchange, error) {
	var out []Exchange
	for line := range bytes.Lines(data) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ex Exchange
		if err := json.Unmarshal(line, &ex); err != nil {
			return out, fmt.Errorf("capture: a drained exchange: %w", err)
		}
		out = append(out, ex)
	}
	return out, nil
}
