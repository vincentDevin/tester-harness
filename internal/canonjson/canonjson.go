// Package canonjson produces canonical JSON: object keys sorted by their UTF-8
// bytes, no insignificant whitespace, no HTML escaping, and numbers kept as
// written. A given JSON value has exactly one canonical byte form, so a hash or
// signature over it is reproducible by anyone. The package is standard-library
// only, so the offline audit verifier that depends on it stays dependency-light.
package canonjson

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Marshal encodes v as canonical JSON. It is the encoder half: callers that
// already hold a Go value (maps, slices, json.Number, json.RawMessage) use it
// directly; Canonical uses it after decoding arbitrary input.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Canonical returns raw re-encoded as canonical JSON. Numbers are preserved
// exactly as written (no float rounding), so "2.50" stays "2.50".
func Canonical(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("canonjson: not JSON: %w", err)
	}
	return Marshal(v)
}
