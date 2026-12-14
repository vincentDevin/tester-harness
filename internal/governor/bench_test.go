package governor

import (
	"testing"
	"time"
)

func BenchmarkGatePaced(b *testing.B) {
	g := New(Config{MinInterval: time.Nanosecond}, nil)
	ctx := b.Context()
	for b.Loop() {
		if err := g.Gate(ctx, 1, "probe"); err != nil {
			b.Fatal(err)
		}
	}
}
