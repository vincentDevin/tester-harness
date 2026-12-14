// Package grpcwire reads and writes the gRPC wire format: the
// length-prefixed message frames of gRPC and gRPC-Web, the gRPC-Web trailer
// frame and text encoding, a call's status, and protobuf messages read
// without their schema. It uses the standard library only.
package grpcwire

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Frame flags.
const (
	flagCompressed = 0x01
	// flagTrailer marks a gRPC-Web frame that carries the call's trailers.
	flagTrailer = 0x80
	headerLen   = 5
)

// Frame is one length-prefixed message.
type Frame struct {
	Compressed bool
	// Trailer is a gRPC-Web trailer frame: Data is header lines.
	Trailer bool
	Data    []byte
}

// ErrTruncated is a frame cut short: its length runs past the data.
var ErrTruncated = errors.New("grpcwire: a frame is cut short")

// Split reads the frames in b, in order. When b ends inside a frame, the
// whole frames before it are returned with ErrTruncated.
func Split(b []byte) ([]Frame, error) {
	var out []Frame
	for len(b) > 0 {
		if len(b) < headerLen {
			return out, ErrTruncated
		}
		n := binary.BigEndian.Uint32(b[1:headerLen])
		if uint64(len(b)-headerLen) < uint64(n) { //nolint:gosec // G115: len(b) >= headerLen is checked above
			return out, ErrTruncated
		}
		out = append(out, Frame{Compressed: b[0]&flagCompressed != 0, Trailer: b[0]&flagTrailer != 0,
			Data: b[headerLen : headerLen+int(n)]})
		b = b[headerLen+int(n):]
	}
	return out, nil
}

// Append appends f to b as a frame.
func Append(b []byte, f Frame) []byte {
	var flags byte
	if f.Compressed {
		flags |= flagCompressed
	}
	if f.Trailer {
		flags |= flagTrailer
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, uint32(len(f.Data))) //nolint:gosec // a frame's length is a uint32 on the wire
	return append(b, f.Data...)
}

// DecodeText decodes a gRPC-Web text body: base64, where each message may
// have been encoded, and padded, on its own.
func DecodeText(b []byte) ([]byte, error) {
	b = bytes.Join(bytes.Fields(b), nil)
	if len(b)%4 != 0 {
		return nil, errors.New("grpcwire: a text body is not whole base64 quanta")
	}
	out := make([]byte, 0, len(b)/4*3)
	var quantum [3]byte
	for i := 0; i < len(b); i += 4 {
		n, err := base64.StdEncoding.Decode(quantum[:], b[i:i+4])
		if err != nil {
			return nil, err
		}
		out = append(out, quantum[:n]...)
	}
	return out, nil
}

// EncodeText encodes a gRPC-Web body as text.
func EncodeText(b []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(b))
}

// ParseTrailers reads a gRPC-Web trailer frame's header lines.
func ParseTrailers(data []byte) http.Header {
	h := http.Header{}
	for line := range strings.Lines(string(data)) {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
		if k = strings.TrimSpace(k); ok && k != "" {
			h.Add(k, strings.TrimSpace(v))
		}
	}
	return h
}

// Status reads a call's grpc-status and grpc-message from the first of hs
// that carries a status: its trailers, or its headers when the reply was
// trailers only. The message is percent-decoded, as gRPC sends it.
func Status(hs ...http.Header) (code int, message string, ok bool) {
	for _, h := range hs {
		v := h.Get("Grpc-Status")
		if v == "" {
			continue
		}
		code, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			continue
		}
		message = h.Get("Grpc-Message")
		if m, err := url.PathUnescape(message); err == nil {
			message = m
		}
		return code, message, true
	}
	return 0, "", false
}

// codeNames are the gRPC status codes, by number.
var codeNames = []string{"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND",
	"ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE",
	"UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

// CodeName names a gRPC status code, or returns "" for one gRPC does not
// define.
func CodeName(code int) string {
	if code < 0 || code >= len(codeNames) {
		return ""
	}
	return codeNames[code]
}
