package auditchain

import (
	"testing"
	"time"
)

func sampleRow() Row {
	return Row{
		ID: 42, EventID: "evt-1", EventType: "tool_call", Source: "agent", ConnID: "conn-1",
		EngagementID: 7, TargetID: "192.0.2.10", ToolName: "nmap", Status: "completed",
		Title: "scanned", Severity: "info", DurationMS: 120,
		Payload: `{"tool":"nmap","target":"192.0.2.10"}`, CreatedAt: time.Unix(1700000000, 123).UTC(),
	}
}

func BenchmarkHashV1(b *testing.B) {
	row := sampleRow()
	prev := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = HashV1(row, prev)
	}
}

func BenchmarkLeaf(b *testing.B) {
	row := sampleRow()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Leaf(row)
	}
}

func BenchmarkLink(b *testing.B) {
	prev := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	leaf := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Link(prev, leaf)
	}
}
