//go:build !noprotobuf

package grpcschema

import (
	"bytes"
	"fmt"
	"math"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"tester-harness/internal/grpcwire"
)

const schemaCaseBudget = grpcwire.MaxCases / 2

// probeText is a string a handler may mistake for code: format verbs,
// template and expression syntax, quotes and SQL comment.
const probeText = `%s%n%x{{7*7}}${7*7}<%= 7*7 %>'"<>;--`

// Cases derives fuzz cases for the method's request from a seed, given as
// protobuf JSON (empty for the empty message): each top-level field unset,
// then set to edge values of its type — extremes, oversized, an undeclared
// enum number, two members of one oneof, a string that is not UTF-8 — and
// then the seed's own wire cases. A string that is not UTF-8 is malformed
// unless the schema is proto2.
func (m *Method) Cases(seed []byte) ([]grpcwire.Case, bool, error) {
	if len(seed) > grpcwire.MaxSeedBytes {
		return nil, false, fmt.Errorf("grpcschema: seed is %d bytes; maximum is %d", len(seed), grpcwire.MaxSeedBytes)
	}
	in := m.desc.Input()
	base := dynamicpb.NewMessage(in)
	if len(bytes.TrimSpace(seed)) > 0 {
		if err := protojson.Unmarshal(seed, base); err != nil {
			return nil, false, fmt.Errorf("grpcschema: the seed is not a %s: %w", in.FullName(), err)
		}
	}
	marshal := func(msg protoreflect.Message) []byte {
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(msg.Interface())
		return b
	}
	var out []grpcwire.Case
	limited := false
	add := func(c grpcwire.Case) {
		if len(out) < schemaCaseBudget {
			out = append(out, c)
		} else {
			limited = true
		}
	}
	with := func(name string, set func(protoreflect.Message)) {
		if len(out) >= schemaCaseBudget {
			limited = true
			return
		}
		msg := proto.Clone(base).ProtoReflect()
		set(msg)
		add(grpcwire.Case{Name: name, Message: marshal(msg)})
	}
	fields := in.Fields()
	for i := range fields.Len() {
		if len(out) >= schemaCaseBudget {
			limited = i < fields.Len()
			break
		}
		fd := fields.Get(i)
		name := string(fd.Name())
		with(name+": unset", func(msg protoreflect.Message) { msg.Clear(fd) })
		switch {
		case fd.IsMap():
			with(name+": up to 1000 entries", func(msg protoreflect.Message) {
				msg.Clear(fd)
				m := msg.Mutable(fd).Map()
				for j := range 1000 {
					m.Set(mapKey(fd.MapKey(), j), m.NewValue())
				}
			})
		case fd.IsList():
			with(name+": 1000 elements", func(msg protoreflect.Message) {
				msg.Clear(fd)
				l := msg.Mutable(fd).List()
				for range 1000 {
					l.Append(l.NewElement())
				}
			})
		default:
			for _, e := range edges(fd) {
				with(name+": "+e.name, func(msg protoreflect.Message) { msg.Set(fd, e.value(msg)) })
			}
			if value, ok := maxPlusOne(fd); ok {
				msg := proto.Clone(base).ProtoReflect()
				msg.Clear(fd)
				wire := grpcwire.AppendVarint(marshal(msg), int32(fd.Number()), value)
				add(grpcwire.Case{Name: name + ": max+1 raw varint", Message: wire, Malformed: true})
			}
			if fd.Kind() == protoreflect.EnumKind {
				msg := proto.Clone(base).ProtoReflect()
				msg.Clear(fd)
				unknown := undeclaredEnum(fd.Enum())
				wire := grpcwire.AppendVarint(marshal(msg), int32(fd.Number()), uint64(int64(unknown))) //nolint:gosec // G115: protobuf encodes a negative enum as its 64-bit two's complement
				add(grpcwire.Case{Name: name + ": undeclared number", Message: wire,
					Malformed: fd.ParentFile().Syntax() == protoreflect.Proto2})
			}
			if fd.Kind() == protoreflect.StringKind {
				msg := proto.Clone(base).ProtoReflect()
				msg.Clear(fd)
				b := grpcwire.AppendBytes(marshal(msg), int32(fd.Number()), []byte{0xff, 0xfe, 0xfd})
				add(grpcwire.Case{Name: name + ": invalid UTF-8", Message: b,
					Malformed: fd.ParentFile().Syntax() != protoreflect.Proto2})
			}
			if o := fd.ContainingOneof(); o != nil && !o.IsSynthetic() && o.Fields().Len() > 1 && o.Fields().Get(0) == fd {
				other := o.Fields().Get(0)
				if other == fd {
					other = o.Fields().Get(1)
				}
				first, second := dynamicpb.NewMessage(in), dynamicpb.NewMessage(in)
				first.Set(fd, first.NewField(fd))
				second.Set(other, second.NewField(other))
				add(grpcwire.Case{Name: fmt.Sprintf("oneof %s: %s and %s both set", o.Name(), fd.Name(), other.Name()),
					Message: append(marshal(first), marshal(second)...), Malformed: true})
			}
			if fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind {
				with(name+": nested depth 64", func(msg protoreflect.Message) {
					msg.Set(fd, protoreflect.ValueOfMessage(deepMessage(fd.Message(), 64)))
				})
			}
		}
	}
	wire, err := grpcwire.WireCases(marshal(base))
	if err != nil {
		return nil, limited, err
	}
	limited = limited || len(wire) == grpcwire.MaxCases
	reserve := min(3, len(wire))
	for _, c := range wire[:len(wire)-reserve] {
		if len(out) >= grpcwire.MaxCases-reserve {
			limited = true
			break
		}
		out = append(out, c)
	}
	for _, c := range wire[len(wire)-reserve:] {
		if len(out) >= grpcwire.MaxCases {
			limited = true
			break
		}
		out = append(out, c)
	}
	return out, limited, nil
}

func mapKey(fd protoreflect.FieldDescriptor, i int) protoreflect.MapKey {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(i%2 != 0).MapKey()
	case protoreflect.StringKind:
		return protoreflect.ValueOfString(fmt.Sprintf("key-%d", i)).MapKey()
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(int32(i)).MapKey() //nolint:gosec // G115: i is a small case index
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(int64(i)).MapKey()
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(uint32(i)).MapKey() //nolint:gosec // G115: i is a small case index
	default:
		return protoreflect.ValueOfUint64(uint64(i)).MapKey() //nolint:gosec // G115: i is a small case index
	}
}

func maxPlusOne(fd protoreflect.FieldDescriptor) (uint64, bool) {
	switch fd.Kind() {
	case protoreflect.Int32Kind:
		return uint64(math.MaxInt32) + 1, true
	case protoreflect.Int64Kind:
		return uint64(math.MaxInt64) + 1, true
	case protoreflect.Uint32Kind:
		return uint64(math.MaxUint32) + 1, true
	default:
		return 0, false
	}
}

func deepMessage(desc protoreflect.MessageDescriptor, depth int) protoreflect.Message {
	root := dynamicpb.NewMessage(desc)
	current := root
	for level := 1; level < depth; level++ {
		fields := current.Descriptor().Fields()
		var next protoreflect.FieldDescriptor
		for i := range fields.Len() {
			fd := fields.Get(i)
			if !fd.IsList() && !fd.IsMap() && (fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind) {
				next = fd
				break
			}
		}
		if next == nil {
			break
		}
		child := dynamicpb.NewMessage(next.Message())
		current.Set(next, protoreflect.ValueOfMessage(child))
		current = child
	}
	return root
}

// edge is a value to set a field to, and what it is.
type edge struct {
	name  string
	value func(protoreflect.Message) protoreflect.Value
}

func val(name string, v protoreflect.Value) edge {
	return edge{name: name, value: func(protoreflect.Message) protoreflect.Value { return v }}
}

// edges are the edge values of a singular field's type.
func edges(fd protoreflect.FieldDescriptor) []edge {
	switch fd.Kind() {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return []edge{val("0", protoreflect.ValueOfInt32(0)), val("-1", protoreflect.ValueOfInt32(-1)),
			val("max int32", protoreflect.ValueOfInt32(math.MaxInt32)), val("min int32", protoreflect.ValueOfInt32(math.MinInt32))}
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return []edge{val("0", protoreflect.ValueOfInt64(0)), val("-1", protoreflect.ValueOfInt64(-1)),
			val("max int64", protoreflect.ValueOfInt64(math.MaxInt64)), val("min int64", protoreflect.ValueOfInt64(math.MinInt64))}
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return []edge{val("0", protoreflect.ValueOfUint32(0)), val("max uint32", protoreflect.ValueOfUint32(math.MaxUint32))}
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return []edge{val("0", protoreflect.ValueOfUint64(0)), val("max uint64", protoreflect.ValueOfUint64(math.MaxUint64))}
	case protoreflect.FloatKind:
		return []edge{val("NaN", protoreflect.ValueOfFloat32(float32(math.NaN()))), val("+Inf", protoreflect.ValueOfFloat32(float32(math.Inf(1))))}
	case protoreflect.DoubleKind:
		return []edge{val("NaN", protoreflect.ValueOfFloat64(math.NaN())), val("-Inf", protoreflect.ValueOfFloat64(math.Inf(-1)))}
	case protoreflect.BoolKind:
		return []edge{val("true", protoreflect.ValueOfBool(true)), val("false", protoreflect.ValueOfBool(false))}
	case protoreflect.StringKind:
		return []edge{val("empty", protoreflect.ValueOfString("")), val("64 KiB", protoreflect.ValueOfString(strings.Repeat("A", grpcwire.LargeLen))),
			val("format and template syntax", protoreflect.ValueOfString(probeText))}
	case protoreflect.BytesKind:
		return []edge{val("empty", protoreflect.ValueOfBytes(nil)), val("64 KiB", protoreflect.ValueOfBytes(bytes.Repeat([]byte{'A'}, grpcwire.LargeLen)))}
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return []edge{{name: "empty message", value: func(msg protoreflect.Message) protoreflect.Value { return msg.NewField(fd) }}}
	}
	return nil
}

func undeclaredEnum(desc protoreflect.EnumDescriptor) protoreflect.EnumNumber {
	used := make(map[protoreflect.EnumNumber]struct{}, desc.Values().Len())
	for i := range desc.Values().Len() {
		used[desc.Values().Get(i).Number()] = struct{}{}
	}
	// Descriptor sets are bounded to 64 MiB, so their enum cannot declare the
	// full positive int32 range; this always finds an unused value.
	for n := int64(0); ; n++ {
		candidate := protoreflect.EnumNumber(n)
		if _, ok := used[candidate]; !ok {
			return candidate
		}
	}
}
