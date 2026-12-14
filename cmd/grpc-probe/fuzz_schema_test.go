//go:build !noprotobuf

package main

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"tester-harness/internal/grpcwire"
)

func TestFuzzUsesDescriptorSeed(t *testing.T) {
	t.Parallel()
	requests := make(chan []byte, 128)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- body
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 0})
		w.Header().Set("Grpc-Status", "0")
	})
	srv := newH2CServer(handler)
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runFuzz(t, "-plaintext", "-protoset="+writeProtoset(t), `-data={"name":"bob"}`,
		"-iterations=500", "-delay-ms=0", "-max-time=5s", target, "test.v1.Svc/Get")
	if code != 0 || res.Error != "" || res.Baseline.GRPCStatus == nil || *res.Baseline.GRPCStatus != 0 {
		t.Fatalf("fuzz = %+v, exit %d", res, code)
	}
	if res.CasesAvailable <= 5 || res.CaseGenerationLimited || res.CasesRun != res.CasesAvailable {
		t.Errorf("schema case count = available %d, run %d, limited %v", res.CasesAvailable, res.CasesRun, res.CaseGenerationLimited)
	}
	if !hasFuzzAnomaly(res.Anomalies, "schema-violating-accept") {
		t.Errorf("malformed schema case was not reported: %+v", res.Anomalies)
	}
	baselineBody := <-requests
	frames, err := grpcwire.Split(baselineBody)
	if err != nil || len(frames) != 1 || !bytes.Equal(frames[0].Data, []byte{0x0a, 3, 'b', 'o', 'b'}) {
		t.Errorf("baseline request = %x, frames=%d, err=%v", baselineBody, len(frames), err)
	}
}
