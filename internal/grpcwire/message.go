package grpcwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Limits on reading a message without its schema. Its bytes are the
// target's or the tool's, so nothing in them is trusted.
const (
	// MaxDepth is how deep nested messages are read; deeper ones are bytes.
	MaxDepth = 16
	// MaxFields is how many fields one Decode reads, nested ones included.
	MaxFields = 10000
)

// Protobuf wire types.
const (
	wireVarint = 0
	wireI64    = 1
	wireLen    = 2
	wireI32    = 5
)

// Field is one field of a message read without its schema. A varint or
// fixed-width value is Uint. A length-delimited value is Text when it is
// printable UTF-8, otherwise Message when it reads as a message, otherwise
// Bytes.
type Field struct {
	Number  int32   `json:"n"`
	Wire    string  `json:"wire"`
	Uint    *uint64 `json:"uint,omitempty"`
	Text    *string `json:"text,omitempty"`
	Message []Field `json:"message,omitempty"`
	Bytes   []byte  `json:"bytes,omitempty"`
}

// errFields stops a decode that has read MaxFields.
var errFields = fmt.Errorf("grpcwire: more than %d fields", MaxFields)

// Decode reads a protobuf message without its schema.
func Decode(b []byte) ([]Field, error) {
	budget := MaxFields
	return decode(b, 0, &budget)
}

func decode(b []byte, depth int, budget *int) ([]Field, error) {
	var out []Field
	for len(b) > 0 {
		if *budget--; *budget < 0 {
			return nil, errFields
		}
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("grpcwire: a field's tag is not a varint")
		}
		b = b[n:]
		num, wire := tag>>3, tag&7
		if num == 0 || num > 1<<29-1 {
			return nil, fmt.Errorf("grpcwire: field number %d is out of range", num)
		}
		f := Field{Number: int32(num)} //nolint:gosec // checked against the largest field number above
		switch wire {
		case wireVarint:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, errors.New("grpcwire: a varint field is cut short")
			}
			f.Wire, f.Uint, b = "varint", &v, b[n:]
		case wireI64:
			if len(b) < 8 {
				return nil, errors.New("grpcwire: a fixed64 field is cut short")
			}
			v := binary.LittleEndian.Uint64(b)
			f.Wire, f.Uint, b = "i64", &v, b[8:]
		case wireI32:
			if len(b) < 4 {
				return nil, errors.New("grpcwire: a fixed32 field is cut short")
			}
			v := uint64(binary.LittleEndian.Uint32(b))
			f.Wire, f.Uint, b = "i32", &v, b[4:]
		case wireLen:
			size, n := binary.Uvarint(b)
			if n <= 0 || size > uint64(len(b)-n) { //nolint:gosec // G115: bounded by len(b) in the check above
				return nil, errors.New("grpcwire: a length-delimited field is cut short")
			}
			val := b[n : n+int(size)] //nolint:gosec // G115: bounded by len(b) in the check above
			b = b[n+int(size):]       //nolint:gosec // G115: bounded by len(b) in the check above
			f.Wire = "len"
			describe(&f, val, depth, budget)
		default:
			return nil, fmt.Errorf("grpcwire: wire type %d is not read", wire)
		}
		out = append(out, f)
	}
	return out, nil
}

// describe fills a length-delimited field from its value.
func describe(f *Field, val []byte, depth int, budget *int) {
	if printable(val) {
		s := string(val)
		f.Text = &s
		return
	}
	if depth+1 < MaxDepth {
		spent := *budget
		if m, err := decode(val, depth+1, budget); err == nil {
			f.Message = m
			return
		}
		*budget = spent
	}
	f.Bytes = val
}

// printable says whether b is UTF-8 text with no control characters but
// line breaks and tabs.
func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}
