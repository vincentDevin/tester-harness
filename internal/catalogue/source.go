package catalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"tester-harness/internal/sandbox"
)

const readBudget = time.Minute

const maxDocumentBytes = 128 << 20

type SandboxSource struct {
	cfg sandbox.Config
}

func NewSandboxSource(cfg sandbox.Config) *SandboxSource { return &SandboxSource{cfg: cfg} }

func (s *SandboxSource) Load(ctx context.Context) ([]Entry, string, error) {
	if s == nil {
		return nil, "", fmt.Errorf("catalogue: no sandbox source configured")
	}

	ctx, cancel := context.WithTimeout(ctx, readBudget)
	defer cancel()

	raw, err := s.read(ctx, "cat", MetasploitMetadataPath)
	if err != nil {
		return nil, "", fmt.Errorf("catalogue: read %s from the sandbox: %w", MetasploitMetadataPath, err)
	}
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("catalogue: %s is empty in the sandbox — is metasploit-framework installed?", MetasploitMetadataPath)
	}

	sum := sha256.Sum256(raw)
	version := FormatVersion(s.frameworkVersion(ctx), "sha256:"+hex.EncodeToString(sum[:])[:12])

	entries, err := ParseMetasploit(bytes.NewReader(raw), version)
	if err != nil {
		return nil, "", err
	}
	return entries, version, nil
}

func (s *SandboxSource) frameworkVersion(ctx context.Context) string {
	out, err := s.read(ctx, "dpkg-query", "-W", "-f=${Version}", "metasploit-framework")
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(out))

	if v == "" || strings.ContainsAny(v, " \t\n") {
		return ""
	}
	return v
}

func (s *SandboxSource) read(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := sandbox.Command(ctx, s.cfg, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, remaining: maxDocumentBytes}
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

type limitedWriter struct {
	w         io.Writer
	remaining int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, fmt.Errorf("catalogue: document exceeds %d bytes", int64(maxDocumentBytes))
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.w.Write(p)
	l.remaining -= int64(n)
	return n, err
}
