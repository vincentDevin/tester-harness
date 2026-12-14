package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"tester-harness/internal/attest"
)

const keyPEMType = "PRIVATE KEY"

var modeChecks = runtime.GOOS != "windows"

type publicKey struct {
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
	KeyID     string `json:"key_id"`
}

func (a *app) cmdSignoff(rest []string) int {
	if len(rest) == 0 {
		a.menuSignoff()
		return 0
	}
	sub, args := rest[0], rest[1:]
	ctx, cancel := a.timeout()
	defer cancel()
	switch sub {
	case "status":
		a.signoffStatus(ctx)
		return 0
	case "keygen":
		fs := a.flags("signoff keygen")
		out := fs.String("out", "operator.key", "private key file to create (0600)")
		if !a.parse(fs, args) {
			return 2
		}
		if err := a.signoffKeygen(*out); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "enrol":
		fs := a.flags("signoff enrol")
		key := fs.String("key", "operator.key", "private key file")
		label := fs.String("label", "workstation", "key label")
		if !a.parse(fs, args) {
			return 2
		}
		if err := a.signoffEnrol(ctx, a.operator, *key, *label); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "roe":
		fs := a.flags("signoff roe")
		key := fs.String("key", "operator.key", "private key file")
		attestation := fs.String("attestation", "authorise the engagement's Rules of Engagement", "sign-off statement")
		draft := fs.Bool("draft", false, "write the draft first (needs --cidr or --host)")
		var cidrs, hosts, classes stringList
		fs.Var(&cidrs, "cidr", "RoE scope CIDR (repeatable)")
		fs.Var(&hosts, "host", "RoE scope hostname (repeatable)")
		fs.Var(&classes, "class", "dangerous class to permit: resource_exhaustion|request_smuggling (repeatable)")
		deviation := fs.String("deviation-tools", "ask", "ask|deny for high-risk tools the RoE does not name")
		pos, ok := a.parseArgs(fs, args)
		if !ok || len(pos) == 0 {
			a.ui.fail("usage: signoff roe <engagement_id> [--draft --cidr …] [--key operator.key]")
			return 2
		}
		id, err := parseID(pos[0])
		if err != nil {
			a.ui.fail("%v", err)
			return 2
		}
		if *draft {
			if err := a.draftRoE(ctx, id, []string(cidrs), []string(hosts), []string(classes), *deviation); err != nil {
				a.ui.fail("%v", err)
				return 1
			}
		}
		if err := a.signoffRoE(ctx, id, *key, *attestation); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	default:
		a.ui.fail("unknown signoff subcommand %q (status|keygen|enrol|roe)", sub)
		return 2
	}
}

func (a *app) signoffStatus(ctx context.Context) {
	var body struct {
		Items []struct {
			ID     int64  `json:"id"`
			Handle string `json:"handle"`
			Keys   []struct {
				KeyID     string `json:"key_id"`
				RevokedAt string `json:"revoked_at"`
			} `json:"keys"`
		} `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/operators", &body); err != nil {
		a.ui.fail("%v", err)
		return
	}
	if len(body.Items) == 0 {
		a.ui.note("no operators enrolled; run: harness-cli signoff keygen && harness-cli signoff enrol")
		return
	}
	for _, op := range body.Items {
		a.ui.printf("%s (id %d)\n", a.ui.bold(op.Handle), op.ID)
		for _, k := range op.Keys {
			revoked := "active"
			if k.RevokedAt != "" {
				revoked = "revoked"
			}
			a.ui.printf("  key %s  %s\n", k.KeyID, revoked)
		}
	}
}

func (a *app) signoffKeygen(path string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := writeKey(path, priv); err != nil {
		return err
	}
	a.ui.ok("private key written to %s (mode 0600; keep it on this machine)", path)
	raw, _ := json.MarshalIndent(describePub(pub), "", "  ")
	a.ui.line(string(raw))
	return nil
}

func (a *app) signoffEnrol(ctx context.Context, operator, keyPath, label string) error {
	priv, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	keyID := attest.KeyID(pub)

	var ops struct {
		Items []struct {
			ID     int64  `json:"id"`
			Handle string `json:"handle"`
			Keys   []struct {
				KeyID string `json:"key_id"`
			} `json:"keys"`
		} `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/operators", &ops); err != nil {
		return err
	}
	var id int64
	for _, op := range ops.Items {
		if op.Handle != operator {
			continue
		}
		id = op.ID
		for _, k := range op.Keys {
			if k.KeyID == keyID {
				a.ui.note("key %s is already enrolled for %s", keyID, operator)
				return nil
			}
		}
	}
	if id == 0 {
		var created struct {
			ID int64 `json:"id"`
		}
		if err := a.postJSON(ctx, "/api/operators", map[string]any{
			"handle": operator, "display_name": label,
		}, &created); err != nil {
			return err
		}
		id = created.ID
		a.ui.ok("operator %s created (id %d)", operator, id)
	}
	stmt, err := attest.EnrolStatement(operator, keyID, time.Now())
	if err != nil {
		return err
	}
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		return err
	}
	if err := a.postJSON(ctx, fmt.Sprintf("/api/operators/%d/keys", id), map[string]any{
		"alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub),
		"label": label, "proof": env,
	}, nil); err != nil {
		return err
	}
	a.ui.ok("enrolled key %s for %s", keyID, operator)
	return nil
}

// draftRoE writes the engagement's draft through the operator API, so a
// one-shot CLI command does not need a bound MCP session.
func (a *app) draftRoE(ctx context.Context, engagement int64, cidrs, hosts, classes []string, deviationTools string) error {
	scope := map[string]any{}
	if len(cidrs) > 0 {
		scope["cidrs"] = cidrs
	}
	if len(hosts) > 0 {
		scope["hostnames"] = hosts
	}
	if len(cidrs) == 0 && len(hosts) == 0 {
		return errors.New("a draft needs --cidr or --host: the scope names what may be tested")
	}
	document := map[string]any{"schema_version": 3, "scope": scope}
	if len(classes) > 0 {
		document["permitted_dangerous_classes"] = classes
	}
	if deviationTools == "" {
		deviationTools = "ask"
	}
	document["deviation"] = map[string]any{"tools": deviationTools, "exploits": "deny"}
	var draft struct {
		Version int `json:"version"`
	}
	if err := a.putJSON(ctx, fmt.Sprintf("/api/engagements/%d/roe/draft", engagement), map[string]any{
		"document": document, "narrative": "drafted by harness-cli",
	}, &draft); err != nil {
		return err
	}
	a.ui.ok("RoE draft v%d written", draft.Version)
	return nil
}

// signPreparedSignoff prepares an operator-signed statement at path, signs it
// with keyPath and returns the DSSE envelope to submit.
func (a *app) signPreparedSignoff(ctx context.Context, path string, fields map[string]any, keyPath string) (any, error) {
	priv, err := loadKey(keyPath)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	keyID := attest.KeyID(pub)
	if fields == nil {
		fields = map[string]any{}
	}
	fields["operator"] = a.operator
	fields["key_id"] = keyID
	var prep struct {
		Statement string `json:"statement"`
		Summary   string `json:"summary"`
	}
	if err := a.postJSON(ctx, path, fields, &prep); err != nil {
		return nil, err
	}
	canonical, err := base64.StdEncoding.DecodeString(prep.Statement)
	if err != nil {
		return nil, fmt.Errorf("prepare returned a bad statement: %w", err)
	}
	stmt, err := attest.ParseStatement(canonical)
	if err != nil {
		return nil, err
	}
	if stmt.KeyID != keyID {
		return nil, fmt.Errorf("the statement names key %s, but %s is %s", stmt.KeyID, keyPath, keyID)
	}
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		return nil, err
	}
	return env, nil
}

func (a *app) signoffRoE(ctx context.Context, engagement int64, keyPath, attestation string) error {
	if engagement == 0 {
		return errors.New("engagement id is required")
	}
	priv, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	keyID := attest.KeyID(pub)

	var prep struct {
		Statement string `json:"statement"`
		Summary   string `json:"summary"`
	}
	if err := a.postJSON(ctx, fmt.Sprintf("/api/engagements/%d/roe/signoff/prepare", engagement), map[string]any{
		"operator": a.operator, "key_id": keyID, "attestation": attestation,
	}, &prep); err != nil {
		return err
	}
	canonical, err := base64.StdEncoding.DecodeString(prep.Statement)
	if err != nil {
		return fmt.Errorf("prepare returned a bad statement: %w", err)
	}
	stmt, err := attest.ParseStatement(canonical)
	if err != nil {
		return err
	}
	if stmt.KeyID != keyID {
		return fmt.Errorf("the statement names key %s, but %s is %s", stmt.KeyID, keyPath, keyID)
	}
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		return err
	}
	var signed struct {
		RoE struct {
			ID      int64 `json:"id"`
			Version int   `json:"version"`
		} `json:"roe"`
		Signoff struct {
			ID int64 `json:"id"`
		} `json:"signoff"`
		Activated  bool `json:"activated"`
		Engagement struct {
			Status string `json:"status"`
		} `json:"engagement"`
	}
	if err := a.postJSON(ctx, fmt.Sprintf("/api/engagements/%d/roe/sign", engagement), map[string]any{
		"envelope": env,
	}, &signed); err != nil {
		return err
	}
	a.ui.ok("RoE v%d signed (roe %d, signoff %d); engagement is %s",
		signed.RoE.Version, signed.RoE.ID, signed.Signoff.ID, signed.Engagement.Status)
	if prep.Summary != "" {
		a.ui.note("%s", prep.Summary)
	}
	return nil
}

// --- key files (mirrors cmd/harness-signoff so keys interoperate) ----------

func describePub(pub ed25519.PublicKey) publicKey {
	return publicKey{Alg: "ed25519", PublicKey: base64.StdEncoding.EncodeToString(pub), KeyID: attest.KeyID(pub)}
}

func writeKey(path string, priv ed25519.PrivateKey) (err error) {
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if modeChecks && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory %s is writable by group or others (mode %04o)", dir, info.Mode().Perm())
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("encode key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists; refusing to overwrite a key", path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	return pem.Encode(f, &pem.Block{Type: keyPEMType, Bytes: der})
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path) //nolint:gosec // G703: the operator names the local key file
	if err != nil {
		return nil, err
	}
	if modeChecks && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is accessible by group or others (mode %04o); run chmod 600 on it", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G703: the operator names the local key file
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != keyPEMType || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("%s is not a single PEM %q block", path, keyPEMType)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, not an Ed25519 key", path, key)
	}
	return priv, nil
}
