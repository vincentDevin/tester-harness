package grpcwire

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

// Limits on reading a captured call.
const (
	// MaxFrames is how many frames of each side are read.
	MaxFrames = 1000
	// maxInflate is how large a compressed frame may grow when read.
	maxInflate = 4 << 20
)

// Message is one side of a captured call: its headers, its body as far as
// it was kept, whether more of it passed, and its trailers.
type Message struct {
	Headers   http.Header
	Body      []byte
	Truncated bool
	Trailers  http.Header
}

// Call is a captured gRPC or gRPC-Web call, made legible: the method it
// named, the status it ended with, and each side's frames read without
// their schema. Notes say what could not be read, and why.
type Call struct {
	Service    string      `json:"service,omitempty"`
	Method     string      `json:"method,omitempty"`
	Web        bool        `json:"web,omitempty"`
	Status     *int        `json:"status,omitempty"`
	StatusName string      `json:"status_name,omitempty"`
	Message    string      `json:"message,omitempty"`
	Request    []FrameView `json:"request,omitempty"`
	Response   []FrameView `json:"response,omitempty"`
	Notes      []string    `json:"notes,omitempty"`
}

// FrameView is one frame as read: its message's fields, or the trailers a
// gRPC-Web trailer frame carries, or why it was not read.
type FrameView struct {
	Bytes      int         `json:"bytes"`
	Compressed bool        `json:"compressed,omitempty"`
	Fields     []Field     `json:"fields,omitempty"`
	Trailers   http.Header `json:"trailers,omitempty"`
	Undecoded  string      `json:"undecoded,omitempty"`
}

// ReadCall reads the call to path from what passed each way. It returns
// nil when neither side says it is gRPC.
func ReadCall(path string, req, resp Message) *Call {
	reqType, respType := mediaType(req.Headers), mediaType(resp.Headers)
	if !isGRPC(reqType) && !isGRPC(respType) {
		return nil
	}
	c := &Call{Web: isWeb(reqType) || isWeb(respType)}
	c.Service, c.Method = splitPath(path)
	budget := MaxFields
	var webTrailers http.Header
	c.Request, _ = c.frames("request", req, isText(reqType), &budget)
	c.Response, webTrailers = c.frames("response", resp, isText(respType), &budget)
	if code, message, ok := Status(resp.Trailers, webTrailers, resp.Headers); ok {
		c.Status, c.StatusName, c.Message = &code, CodeName(code), message
	}
	return c
}

// frames reads one side's frames, and the trailers a gRPC-Web trailer
// frame among them carries.
func (c *Call) frames(side string, m Message, text bool, budget *int) ([]FrameView, http.Header) {
	body := m.Body
	if text {
		if m.Truncated {
			body = body[:len(body)-len(body)%4]
		}
		decoded, err := DecodeText(body)
		if err != nil {
			c.Notes = append(c.Notes, fmt.Sprintf("the %s is not gRPC-Web text: %v", side, err))
			return nil, nil
		}
		body = decoded
	}
	frames, err := Split(body)
	switch {
	case errors.Is(err, ErrTruncated) && m.Truncated:
		c.Notes = append(c.Notes, fmt.Sprintf("the %s was kept only in part: its last frame is cut short", side))
	case err != nil:
		c.Notes = append(c.Notes, fmt.Sprintf("the %s's last frame is cut short", side))
	}
	if len(frames) > MaxFrames {
		c.Notes = append(c.Notes, fmt.Sprintf("the %s has %d frames; the first %d are read", side, len(frames), MaxFrames))
		frames = frames[:MaxFrames]
	}
	encoding := strings.ToLower(strings.TrimSpace(m.Headers.Get("Grpc-Encoding")))
	var views []FrameView
	var trailers http.Header
	for _, f := range frames {
		v := FrameView{Bytes: len(f.Data), Compressed: f.Compressed}
		data := f.Data
		switch {
		case f.Trailer:
			v.Trailers = ParseTrailers(data)
			trailers = v.Trailers
			views = append(views, v)
			continue
		case f.Compressed && encoding != "gzip":
			v.Undecoded = "compressed with " + encoding + ", which is not read"
			if encoding == "" {
				v.Undecoded = "compressed, with no grpc-encoding named"
			}
			views = append(views, v)
			continue
		case f.Compressed:
			inflated, err := inflate(data)
			if err != nil {
				v.Undecoded = err.Error()
				views = append(views, v)
				continue
			}
			data = inflated
		}
		if *budget <= 0 {
			v.Undecoded = fmt.Sprintf("not read: the call's first %d fields were", MaxFields)
		} else if fields, err := decode(data, 0, budget); err != nil {
			v.Undecoded = err.Error()
		} else {
			v.Fields = fields
		}
		views = append(views, v)
	}
	return views, trailers
}

// inflate reads a gzip-compressed message, up to maxInflate bytes.
func inflate(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxInflate+1))
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if len(out) > maxInflate {
		return nil, fmt.Errorf("gzip: inflates past %d bytes", maxInflate)
	}
	return out, nil
}

func mediaType(h http.Header) string {
	t, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return t
}

func isGRPC(t string) bool { return strings.HasPrefix(t, "application/grpc") }
func isWeb(t string) bool  { return strings.HasPrefix(t, "application/grpc-web") }
func isText(t string) bool { return strings.HasPrefix(t, "application/grpc-web-text") }

// splitPath reads /package.Service/Method.
func splitPath(path string) (service, method string) {
	service, method, ok := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if !ok {
		return "", ""
	}
	return service, method
}
