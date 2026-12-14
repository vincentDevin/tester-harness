package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"tester-harness/internal/attest"
)

// maxInput bounds a statement or envelope read from a file or stdin.
const maxInput = 1 << 20

func cmdSign(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flags("sign", stderr)
	keyPath := fs.String("key", "", "private key file")
	in := fs.String("in", "-", "prepared statement: canonical JSON, base64, or the prepare response; - for stdin")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := required(fs, "key"); err != nil {
		return err
	}
	priv, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	raw, err := readInput(*in, stdin)
	if err != nil {
		return err
	}
	stmt, canonical, err := parseStatementInput(raw)
	if err != nil {
		return err
	}
	if keyID := attest.KeyID(publicOf(priv)); stmt.KeyID != keyID {
		return fmt.Errorf("the statement names key %s, but -key is %s; prepare it for this key", stmt.KeyID, keyID)
	}
	fmt.Fprint(stderr, summarize(stmt, canonical))
	// ParseStatement accepted only canonical bytes, so Sign signs exactly the
	// prepared bytes.
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		return err
	}
	return writeJSON(stdout, env)
}

func cmdVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flags("verify", stderr)
	pubB64 := fs.String("pub", "", "signer's public key (base64), as printed by keygen or pubkey")
	in := fs.String("in", "-", "envelope, or a request body carrying it as envelope or proof; - for stdin")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := required(fs, "pub"); err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("-pub must be base64 of a 32-byte Ed25519 public key")
	}
	raw, err := readInput(*in, stdin)
	if err != nil {
		return err
	}
	env, err := parseEnvelopeInput(raw)
	if err != nil {
		return err
	}
	keyID := attest.KeyID(pub)
	verified, err := attest.Verify(env, func(kid string) (ed25519.PublicKey, bool) {
		return pub, kid == keyID
	})
	if err != nil {
		return fmt.Errorf("%w: %w", errVerify, err)
	}
	fmt.Fprintf(stderr, "verified: signed by key %s\n", keyID)
	return writeJSON(stdout, verified[0].Statement)
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxInput {
		return nil, fmt.Errorf("input is larger than %d bytes", maxInput)
	}
	return raw, nil
}

// parseStatementInput accepts a prepared statement as its canonical bytes,
// their base64, or the prepare response carrying them as "statement".
func parseStatementInput(raw []byte) (attest.Statement, []byte, error) {
	text := bytes.TrimSpace(raw)
	if len(text) == 0 {
		return attest.Statement{}, nil, errors.New("no statement on input")
	}
	if text[0] == '{' {
		stmt, err := attest.ParseStatement(text)
		if err == nil {
			return stmt, text, nil
		}
		var prepared struct {
			Statement string `json:"statement"`
		}
		if jerr := json.Unmarshal(text, &prepared); jerr != nil || prepared.Statement == "" {
			return attest.Statement{}, nil, fmt.Errorf("input is neither a canonical statement nor a prepare response: %w", err)
		}
		text = []byte(prepared.Statement)
	}
	canonical, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return attest.Statement{}, nil, errors.New("input is not a statement, base64 of one, or a prepare response")
	}
	stmt, err := attest.ParseStatement(canonical)
	if err != nil {
		return attest.Statement{}, nil, err
	}
	return stmt, canonical, nil
}

// parseEnvelopeInput accepts an envelope, or a request body carrying one as
// "envelope" (a sign-off) or "proof" (a key enrolment).
func parseEnvelopeInput(raw []byte) (attest.Envelope, error) {
	var body struct {
		attest.Envelope
		Wrapped *attest.Envelope `json:"envelope"`
		Proof   *attest.Envelope `json:"proof"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return attest.Envelope{}, fmt.Errorf("input is not a JSON envelope: %w", err)
	}
	switch {
	case body.Wrapped != nil:
		return *body.Wrapped, nil
	case body.Proof != nil:
		return *body.Proof, nil
	case body.Payload != "":
		return body.Envelope, nil
	}
	return attest.Envelope{}, errors.New("input holds no envelope")
}

// summarize describes what is about to be signed, for the operator to read.
func summarize(s attest.Statement, canonical []byte) string {
	var b strings.Builder
	sum := sha256.Sum256(canonical)
	b.WriteString("Signing this statement:\n")
	row := func(k, v string) { fmt.Fprintf(&b, "  %-17s %s\n", k, v) }
	row("kind", s.Kind)
	row("operator", s.Operator)
	row("key", s.KeyID)
	if s.EngagementID != 0 {
		row("engagement", fmt.Sprint(s.EngagementID))
	}
	var subject map[string]any
	dec := json.NewDecoder(bytes.NewReader(s.Subject))
	dec.UseNumber()
	if dec.Decode(&subject) == nil {
		keys := make([]string, 0, len(subject))
		for k := range subject {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := fmt.Sprint(subject[k])
			if v == "" {
				v = "(none)"
			}
			row(k, v)
		}
	}
	row("attestation", s.Attestation)
	if s.ChainRowID != 0 {
		row("after audit row", fmt.Sprintf("%d (%s)", s.ChainRowID, s.ChainHead))
	}
	row("issued at", s.IssuedAt)
	row("statement sha256", hex.EncodeToString(sum[:]))
	return b.String()
}
