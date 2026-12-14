package grpcwire

import "testing"

func BenchmarkAppendFrame(b *testing.B) {
	frame := Frame{Data: make([]byte, 1024)}
	dst := make([]byte, 0, headerLen+len(frame.Data))
	b.SetBytes(int64(cap(dst)))
	for b.Loop() {
		_ = Append(dst[:0], frame)
	}
}

func BenchmarkSplitFrame(b *testing.B) {
	wire := Append(nil, Frame{Data: make([]byte, 1024)})
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		if _, err := Split(wire); err != nil {
			b.Fatal(err)
		}
	}
}
