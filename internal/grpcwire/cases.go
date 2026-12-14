package grpcwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Case is one fuzz case: a request message, what was done to it, and
// whether its encoding is malformed, so that a server should refuse it.
type Case struct {
	Name      string
	Message   []byte
	Malformed bool
}

// LargeLen is the size of the oversized values the cases send.
const LargeLen = 64 << 10

// MaxSeedBytes bounds the caller-supplied message kept in each generated case.
const MaxSeedBytes = 64 << 10

// MaxCases bounds the number of message cases derived from a seed.
const MaxCases = 500

// span is one top-level field of a message, as it lies on the wire.
type span struct {
	num  int32
	wire uint64
	raw  []byte // the whole field, tag included
}

// spans splits a message into its top-level fields.
func spans(b []byte) ([]span, error) {
	var out []span
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29-1 {
			return nil, errors.New("grpcwire: a field's tag is not a field number")
		}
		size := n
		switch wire := tag & 7; wire {
		case wireVarint:
			_, m := binary.Uvarint(b[n:])
			if m <= 0 {
				return nil, errors.New("grpcwire: a varint field is cut short")
			}
			size += m
		case wireI64:
			size += 8
		case wireI32:
			size += 4
		case wireLen:
			l, m := binary.Uvarint(b[n:])
			if m <= 0 || l > uint64(len(b)-n-m) { //nolint:gosec // G115: bounded by len(b) in the check above
				return nil, errors.New("grpcwire: a length-delimited field is cut short")
			}
			size += m + int(l) //nolint:gosec // G115: bounded by len(b) in the check above
		default:
			return nil, fmt.Errorf("grpcwire: wire type %d is not read", wire)
		}
		if size > len(b) {
			return nil, errors.New("grpcwire: a field is cut short")
		}
		out = append(out, span{num: int32(tag >> 3), wire: tag & 7, raw: b[:size]}) //nolint:gosec // checked against the largest field number above
		b = b[size:]
	}
	return out, nil
}

// AppendTag appends field num's tag for wire type wire.
func AppendTag(b []byte, num int32, wire uint64) []byte {
	return binary.AppendUvarint(b, uint64(num)<<3|wire) //nolint:gosec // field numbers are positive
}

// AppendVarint appends field num as a varint.
func AppendVarint(b []byte, num int32, v uint64) []byte {
	return binary.AppendUvarint(AppendTag(b, num, wireVarint), v)
}

// AppendBytes appends field num as length-delimited bytes.
func AppendBytes(b []byte, num int32, v []byte) []byte {
	return append(binary.AppendUvarint(AppendTag(b, num, wireLen), uint64(len(v))), v...)
}

// Edge values, as fields of a given number.
var (
	invalidUTF8 = []byte{0xff, 0xfe, 0xfd}
	large       = bytes.Repeat([]byte{'A'}, LargeLen)
)

// WireCases derives fuzz cases from seed by its wire structure alone, for
// when no schema says what its fields are: each top-level field's value
// replaced by edge values of its wire type, the field dropped and repeated,
// its encoding broken; then an empty message and a field the seed lacks.
func WireCases(seed []byte) ([]Case, error) {
	if len(seed) > MaxSeedBytes {
		return nil, fmt.Errorf("grpcwire: seed is %d bytes; maximum is %d", len(seed), MaxSeedBytes)
	}
	fields, err := spans(seed)
	if err != nil {
		return nil, err
	}
	var out []Case
	add := func(c Case) {
		// Keep room for the three schema-less cases that do not depend on a
		// field in the seed.
		if len(out) < MaxCases-3 {
			out = append(out, c)
		}
	}
	replace := func(i int, name string, field []byte, malformed bool) {
		var b []byte
		for j, f := range fields {
			if j == i {
				b = append(b, field...)
			} else {
				b = append(b, f.raw...)
			}
		}
		add(Case{Name: fmt.Sprintf("field %d: %s", fields[i].num, name), Message: b, Malformed: malformed})
	}
	for i, f := range fields {
		if len(out) >= MaxCases-3 {
			break
		}
		switch f.wire {
		case wireVarint:
			replace(i, "varint 0", AppendVarint(nil, f.num, 0), false)
			replace(i, "varint 2^63", AppendVarint(nil, f.num, 1<<63), false)
			replace(i, "varint max uint64", AppendVarint(nil, f.num, math.MaxUint64), false)
			overlong := append(AppendTag(nil, f.num, wireVarint), bytes.Repeat([]byte{0xff}, 10)...)
			replace(i, "varint longer than 10 bytes", append(overlong, 0x01), true)
		case wireI64:
			replace(i, "fixed64 max", binary.LittleEndian.AppendUint64(AppendTag(nil, f.num, wireI64), math.MaxUint64), false)
		case wireI32:
			replace(i, "fixed32 max", binary.LittleEndian.AppendUint32(AppendTag(nil, f.num, wireI32), math.MaxUint32), false)
		case wireLen:
			replace(i, "empty", AppendBytes(nil, f.num, nil), false)
			replace(i, "64 KiB", AppendBytes(nil, f.num, large), false)
			replace(i, "invalid UTF-8", AppendBytes(nil, f.num, invalidUTF8), false)
			cut := binary.AppendUvarint(AppendTag(nil, f.num, wireLen), 1<<20)
			replace(i, "length past the message", append(cut, 'x'), true)
		}
		replace(i, "dropped", nil, false)
		replace(i, "repeated", append(append([]byte(nil), f.raw...), f.raw...), false)
	}
	out = append(out,
		Case{Name: "empty message", Message: []byte{}},
		Case{Name: "an unknown field", Message: AppendVarint(append([]byte(nil), seed...), 1<<29-1, 1)},
		Case{Name: "wire type 3 (a group)", Message: append(append([]byte(nil), seed...), AppendTag(nil, 1, 3)...), Malformed: true},
	)
	return out, nil
}

// FrameCases are fuzz cases on a request's framing, built around msg:
// what a server must refuse however its handler treats the message.
func FrameCases(msg []byte) []FrameCase {
	frame := Append(nil, Frame{Data: msg})
	long := append([]byte{0}, binary.BigEndian.AppendUint32(nil, uint32(len(msg))+16)...) //nolint:gosec // a test message is far under 4 GiB
	return []FrameCase{
		{Name: "frame: no frame", Body: []byte{}},
		{Name: "frame: length past the body", Body: append(long, msg...), Malformed: true},
		{Name: "frame: a header cut short", Body: frame[:3], Malformed: true},
		{Name: "frame: compressed, with no encoding named", Body: Append(nil, Frame{Compressed: true, Data: msg}), Malformed: true},
		{Name: "frame: two messages", Body: append(append([]byte(nil), frame...), frame...)},
	}
}

// FrameCase is a fuzz case on a request's framing: a whole body, and
// whether a server must refuse it.
type FrameCase struct {
	Name      string
	Body      []byte
	Malformed bool
}
