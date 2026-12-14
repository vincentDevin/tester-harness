package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/subject"
)

// SignoffCheck is one check of a stored sign-off, named so a failure says
// what was altered.
type SignoffCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Names of the sign-off checks.
const (
	CheckStatementDigest = "statement_digest"
	CheckEnvelope        = "envelope"
	CheckSignature       = "signature"
	CheckKeyState        = "key_state"
	CheckRecord          = "record"
	CheckSubject         = "subject"
	CheckChainAnchor     = "chain_anchor"
)

// SignoffVerification is the result of re-checking one stored sign-off.
type SignoffVerification struct {
	ID     int64          `json:"id"`
	Kind   string         `json:"kind"`
	Valid  bool           `json:"valid"`
	Checks []SignoffCheck `json:"checks"`
}

// Failed lists the names of the checks that failed.
func (v SignoffVerification) Failed() []string {
	var out []string
	for _, c := range v.Checks {
		if !c.OK {
			out = append(out, c.Name)
		}
	}
	return out
}

// InvalidSignoff is a sign-off that failed verification and the checks it failed.
type InvalidSignoff struct {
	ID     int64    `json:"id"`
	Kind   string   `json:"kind"`
	Failed []string `json:"failed"`
}

// SignoffsVerification summarises re-checking every stored sign-off.
type SignoffsVerification struct {
	Valid   bool             `json:"valid"`
	Checked int              `json:"checked"`
	Invalid []InvalidSignoff `json:"invalid"`
	// Anchors summarises the sign-offs' chain anchors; reported beside the
	// chain's checkpoints rather than in here.
	Anchors AnchorStatus `json:"-"`
}

// AnchorStatus is what verification found of the operator sign-offs' chain
// anchors: each commits to the chain head it was signed after, so an operator
// signature also vouches for the history before it.
type AnchorStatus struct {
	Count       int   `json:"count"`
	LatestRowID int64 `json:"latest_row_id,omitempty"`
	// Broken counts the anchors that no longer match the chain.
	Broken int `json:"broken"`
}

// Verify re-checks a stored sign-off from the database alone: the statement
// bytes against their digest and the envelope; the signature against the key
// enrolled under key_id; that key's state when it signed; the stored record
// against the statement; the subject recomputed from what it approved (the
// RoE content hash from the stored document, an authorization digest from the
// stored bytes); and its audit-chain anchor.
func (s *Signoffs) Verify(ctx context.Context, id int64) (SignoffVerification, error) {
	if s == nil {
		return SignoffVerification{}, errUnconfiguredSignoffs
	}
	sf, err := s.Get(ctx, id)
	if err != nil {
		return SignoffVerification{}, err
	}
	out := SignoffVerification{ID: sf.ID, Kind: sf.Kind}
	check := func(name string, err error) {
		c := SignoffCheck{Name: name, OK: err == nil}
		if err != nil {
			c.Detail = err.Error()
		}
		out.Checks = append(out.Checks, c)
	}

	sum := sha256.Sum256(sf.Statement)
	if got := hex.EncodeToString(sum[:]); got != sf.StatementSHA256 {
		check(CheckStatementDigest, fmt.Errorf("the stored statement hashes to %s, not the recorded %s", got, sf.StatementSHA256))
	} else {
		check(CheckStatementDigest, nil)
	}

	// The signed payload is the reference; the stored statement is its copy.
	// Fall back to the copy only when the envelope cannot be read.
	var env attest.Envelope
	signed := sf.Statement
	readErr := json.Unmarshal(sf.Envelope, &env)
	if readErr == nil {
		payload, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil {
			readErr = errors.New("the envelope payload is not base64")
		} else {
			signed = payload
		}
	}
	switch {
	case readErr != nil:
		check(CheckEnvelope, readErr)
	case !bytes.Equal(signed, sf.Statement):
		check(CheckEnvelope, errors.New("the stored statement differs from the signed payload"))
	default:
		check(CheckEnvelope, nil)
	}

	key, op, keyErr := s.keyAt(ctx, sf.KeyID)
	check(CheckSignature, verifyStoredSignature(env, readErr, key, keyErr, sf.KeyID))
	check(CheckKeyState, keyStateAt(key, op, keyErr, sf))

	stmt, err := attest.ParseStatement(signed)
	if err != nil {
		check(CheckRecord, fmt.Errorf("the signed statement is unreadable: %w", err))
		check(CheckSubject, errors.New("the signed statement is unreadable"))
		check(CheckChainAnchor, errors.New("the signed statement is unreadable"))
	} else {
		check(CheckRecord, recordMatches(sf, stmt, key, op, keyErr))
		check(CheckSubject, s.subjectMatches(ctx, sf, stmt))
		check(CheckChainAnchor, checkStoredAnchor(ctx, s.pool, stmt))
	}

	out.Valid = len(out.Failed()) == 0
	return out, nil
}

// VerifyAll re-checks every stored sign-off.
func (s *Signoffs) VerifyAll(ctx context.Context) (SignoffsVerification, error) {
	if s == nil {
		return SignoffsVerification{}, errUnconfiguredSignoffs
	}
	type stored struct {
		ID     int64
		Anchor *int64
	}
	all, err := collect(ctx, s.pool, "list signoffs", func(r pgx.Row) (sf stored, err error) {
		err = r.Scan(&sf.ID, &sf.Anchor)
		return sf, err
	}, `SELECT id, chain_row_id FROM harness.signoffs ORDER BY id`)
	if err != nil {
		return SignoffsVerification{}, err
	}
	out := SignoffsVerification{Invalid: []InvalidSignoff{}}
	for _, sf := range all {
		v, err := s.Verify(ctx, sf.ID)
		if err != nil {
			return SignoffsVerification{}, err
		}
		out.Checked++
		failed := v.Failed()
		if !v.Valid {
			out.Invalid = append(out.Invalid, InvalidSignoff{ID: v.ID, Kind: v.Kind, Failed: failed})
		}
		if sf.Anchor != nil {
			out.Anchors.Count++
			out.Anchors.LatestRowID = max(out.Anchors.LatestRowID, *sf.Anchor)
			if slices.Contains(failed, CheckChainAnchor) {
				out.Anchors.Broken++
			}
		}
	}
	out.Valid = len(out.Invalid) == 0
	return out, nil
}

// keyAt loads the key enrolled under keyID in any state, with its operator.
func (s *Signoffs) keyAt(ctx context.Context, keyID string) (OperatorKey, Operator, error) {
	key, err := scanOperatorKey(s.pool.QueryRow(ctx, `SELECT `+operatorKeyColumns+` FROM harness.operator_keys WHERE key_id = $1`, keyID))
	if errors.Is(err, pgx.ErrNoRows) {
		return OperatorKey{}, Operator{}, fmt.Errorf("no key %s is enrolled", keyID)
	}
	if err != nil {
		return OperatorKey{}, Operator{}, fmt.Errorf("load key %s: %w", keyID, err)
	}
	op, err := scanOperator(s.pool.QueryRow(ctx, `SELECT `+operatorColumns+` FROM harness.operators WHERE id = $1`, key.OperatorID))
	if err != nil {
		return OperatorKey{}, Operator{}, fmt.Errorf("load the operator of key %s: %w", keyID, err)
	}
	return key, op, nil
}

func verifyStoredSignature(env attest.Envelope, envErr error, key OperatorKey, keyErr error, keyID string) error {
	switch {
	case envErr != nil:
		return errors.New("the envelope is unreadable")
	case keyErr != nil:
		return keyErr
	}
	verified, err := attest.Verify(env, func(kid string) (ed25519.PublicKey, bool) {
		return ed25519.PublicKey(key.PublicKey), kid == keyID
	})
	if err != nil {
		return fmt.Errorf("no valid signature by key %s: %w", keyID, err)
	}
	if len(verified) != len(env.Signatures) {
		return errors.New("the envelope carries a signature that does not verify")
	}
	return nil
}

// keyStateAt refuses a signature made after its key was revoked or marked
// compromised, or after its operator was disabled. A later revocation does not
// undo an earlier signature.
func keyStateAt(key OperatorKey, op Operator, keyErr error, sf Signoff) error {
	if keyErr != nil {
		return keyErr
	}
	return subject.KeyState{KeyID: key.KeyID, RevokedAt: key.RevokedAt, CompromisedSince: key.CompromisedSince,
		Operator: op.Handle, DisabledAt: op.DisabledAt}.At(sf.CreatedAt)
}

// recordMatches checks the stored record says what the signed statement says.
func recordMatches(sf Signoff, stmt attest.Statement, key OperatorKey, op Operator, keyErr error) error {
	var engagementID int64
	if sf.EngagementID != nil {
		engagementID = *sf.EngagementID
	}
	var chainRowID int64
	if sf.ChainRowID != nil {
		chainRowID = *sf.ChainRowID
	}
	switch {
	case sf.Kind != stmt.Kind:
		return fmt.Errorf("recorded kind %q, signed %q", sf.Kind, stmt.Kind)
	case engagementID != stmt.EngagementID:
		return fmt.Errorf("recorded engagement %d, signed %d", engagementID, stmt.EngagementID)
	case sf.KeyID != stmt.KeyID:
		return fmt.Errorf("recorded key %s, signed %s", sf.KeyID, stmt.KeyID)
	case sf.ChainHead != stmt.ChainHead || chainRowID != stmt.ChainRowID:
		return errors.New("the recorded chain anchor differs from the signed one")
	case !bytes.Equal(sf.Subject, stmt.Subject) && !jsonEqual(sf.Subject, stmt.Subject):
		return errors.New("the recorded subject differs from the signed one")
	case keyErr == nil && (sf.OperatorID != op.ID || stmt.Operator != op.Handle):
		return fmt.Errorf("the statement names operator %q, but key %s belongs to %q", stmt.Operator, key.KeyID, op.Handle)
	}
	return nil
}

func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

// subjectMatches recomputes the subject from what the sign-off approved.
func (s *Signoffs) subjectMatches(ctx context.Context, sf Signoff, stmt attest.Statement) error {
	switch stmt.Kind {
	case SignoffKindRoE:
		var got RoESubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.roeSubject(ctx, sf.ID, stmt.EngagementID)
		if err != nil {
			return err
		}
		if want.AuthorizationSHA256 != got.AuthorizationSHA256 {
			// The engagement's authorization may change after signing: check
			// the one the statement names still exists and is intact.
			if err := s.authorizationIntact(ctx, got.AuthorizationSHA256); err != nil {
				return err
			}
			want.AuthorizationSHA256 = got.AuthorizationSHA256
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindAuthorization:
		var got AuthorizationSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.authorizationSubjectFor(ctx, sf.ID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindAuthorizationScope:
		var got AuthorizationScopeSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.authorizationScopeSubjectFor(ctx, sf.ID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindCheckpoint:
		var got CheckpointSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.checkpointSubjectFor(ctx, sf.ID, stmt.EngagementID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindRiskAcceptance, SignoffKindFalsePositive:
		var got TriageSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.triageSubjectFor(ctx, sf.ID, stmt.EngagementID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindTerminalSend:
		var got TerminalSendSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.terminalSendSubjectFor(ctx, sf.ID, stmt.EngagementID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindApproval:
		var got ApprovalSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.approvalSubjectFor(ctx, sf.ID, stmt.EngagementID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	case SignoffKindPoCApproval:
		var got PoCApprovalSubject
		if err := strictJSON(stmt.Subject, &got); err != nil {
			return err
		}
		want, err := s.pocApprovalSubjectFor(ctx, sf.ID)
		if err != nil {
			return err
		}
		if got != want {
			return subjectDiff(got, want)
		}
		return nil
	}
	return fmt.Errorf("no rule recomputes the subject of a %q sign-off", stmt.Kind)
}

// approvalSubjectFor recomputes an approval sign-off's subject from the
// request it decided: its tool, the digest of its stored arguments, and the
// decision recorded on it.
// checkpointSubjectFor recomputes a signed answer from the checkpoint that
// references it: the snapshot as stored and the answer as stored.
func (s *Signoffs) checkpointSubjectFor(ctx context.Context, signoffID, engagementID int64) (CheckpointSubject, error) {
	c, err := scanCheckpoint(s.pool.QueryRow(ctx, `SELECT `+checkpointColumns+`
		FROM harness.operator_checkpoints WHERE signoff_id = $1`, signoffID))
	if errors.Is(err, pgx.ErrNoRows) {
		return CheckpointSubject{}, errors.New("no checkpoint references this sign-off")
	}
	if err != nil {
		return CheckpointSubject{}, fmt.Errorf("load the answered checkpoint: %w", err)
	}
	if c.EngagementID != engagementID {
		return CheckpointSubject{}, fmt.Errorf("checkpoint %d belongs to engagement %d, not %d", c.ID, c.EngagementID, engagementID)
	}
	return checkpointSubject(c, c.Answer, c.AnswerChoice)
}

func (s *Signoffs) approvalSubjectFor(ctx context.Context, signoffID, engagementID int64) (ApprovalSubject, error) {
	// A decision on a request that separates duties is its own row.
	var (
		approvalID int64
		approved   bool
	)
	err := s.pool.QueryRow(ctx, `SELECT approval_id, approved FROM harness.approval_decisions WHERE signoff_id = $1`, signoffID).
		Scan(&approvalID, &approved)
	switch {
	case err == nil:
		req, err := scanApproval(s.pool.QueryRow(ctx, `SELECT `+approvalColumns+` FROM harness.approval_requests WHERE id = $1`, approvalID))
		if err != nil {
			return ApprovalSubject{}, fmt.Errorf("load the decided approval request: %w", err)
		}
		if req.EngagementID != engagementID {
			return ApprovalSubject{}, fmt.Errorf("approval request %d belongs to engagement %d, not %d", req.ID, req.EngagementID, engagementID)
		}
		decision := DecisionDeny
		if approved {
			decision = DecisionApprove
		}
		return approvalSubject(req, decision)
	case !errors.Is(err, pgx.ErrNoRows):
		return ApprovalSubject{}, fmt.Errorf("load the decision: %w", err)
	}
	req, err := scanApproval(s.pool.QueryRow(ctx, `SELECT `+approvalColumns+`
		FROM harness.approval_requests WHERE decision_signoff_id = $1`, signoffID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalSubject{}, errors.New("no approval request references this sign-off")
	}
	if err != nil {
		return ApprovalSubject{}, fmt.Errorf("load the decided approval request: %w", err)
	}
	if req.EngagementID != engagementID {
		return ApprovalSubject{}, fmt.Errorf("approval request %d belongs to engagement %d, not %d", req.ID, req.EngagementID, engagementID)
	}
	var decision string
	switch req.Status {
	case ApprovalApproved:
		decision = DecisionApprove
	case ApprovalDenied:
		decision = DecisionDeny
	default:
		return ApprovalSubject{}, fmt.Errorf("approval request %d is %s, not decided", req.ID, req.Status)
	}
	return approvalSubject(req, decision)
}

// subjectDiff names each subject field whose signed value differs from the
// one recomputed from the database.
func subjectDiff(signed, now any) error {
	var a, b map[string]any
	ra, _ := json.Marshal(signed)
	rb, _ := json.Marshal(now)
	_ = json.Unmarshal(ra, &a)
	_ = json.Unmarshal(rb, &b)
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var diffs []string
	for _, k := range keys {
		if fmt.Sprint(a[k]) != fmt.Sprint(b[k]) {
			diffs = append(diffs, fmt.Sprintf("%s: signed %v, now %v", k, a[k], b[k]))
		}
	}
	return errors.New(strings.Join(diffs, "; "))
}

func strictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("the signed subject is unreadable: %w", err)
	}
	return nil
}

// roeSubject recomputes an RoE sign-off's subject from the version it put in
// force: the content hash from the stored document, and the digest of the
// authorization attached to its engagement now.
func (s *Signoffs) roeSubject(ctx context.Context, signoffID, engagementID int64) (RoESubject, error) {
	var (
		r         RoESubject
		eng       int64
		document  []byte
		narrative string
		stored    string
	)
	err := s.pool.QueryRow(ctx, `SELECT id, engagement_id, version, document, narrative, content_hash
		FROM harness.roe_documents WHERE signoff_id = $1`, signoffID).Scan(&r.RoEID, &eng, &r.Version, &document, &narrative, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return RoESubject{}, errors.New("no RoE version references this sign-off")
	}
	if err != nil {
		return RoESubject{}, fmt.Errorf("load the signed RoE: %w", err)
	}
	if eng != engagementID {
		return RoESubject{}, fmt.Errorf("the signed RoE belongs to engagement %d, not %d", eng, engagementID)
	}
	if r.ContentHash, err = roe.ContentHash(eng, r.Version, document, narrative); err != nil {
		return RoESubject{}, fmt.Errorf("recompute the RoE content hash: %w", err)
	}
	if stored != r.ContentHash {
		return RoESubject{}, fmt.Errorf("RoE %d's stored document hashes to %s, not its recorded %s", r.RoEID, r.ContentHash, stored)
	}
	err = s.pool.QueryRow(ctx, `SELECT COALESCE(a.document_sha256, '') FROM harness.engagements e
		LEFT JOIN harness.authorizations a ON a.id = e.authorization_id WHERE e.id = $1`, eng).Scan(&r.AuthorizationSHA256)
	if err != nil {
		return RoESubject{}, fmt.Errorf("load the engagement's authorization: %w", err)
	}
	return r, nil
}

// authorizationIntact checks the authorization with this digest is stored
// and its bytes still hash to it. An empty digest names none.
func (s *Signoffs) authorizationIntact(ctx context.Context, digest string) error {
	if digest == "" {
		return nil
	}
	var doc []byte
	err := s.pool.QueryRow(ctx, `SELECT document FROM harness.authorizations WHERE document_sha256 = $1`, digest).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("no stored authorization has the signed digest %s", digest)
	}
	if err != nil {
		return fmt.Errorf("load authorization %s: %w", digest, err)
	}
	if sum := sha256.Sum256(doc); hex.EncodeToString(sum[:]) != digest {
		return fmt.Errorf("the stored authorization %s no longer hashes to its digest", digest)
	}
	return nil
}

// authorizationSubjectFor recomputes an authorization sign-off's subject from
// the record it attests, hashing the stored document bytes.
func (s *Signoffs) authorizationSubjectFor(ctx context.Context, signoffID int64) (AuthorizationSubject, error) {
	var (
		doc         []byte
		client      string
		from, until *time.Time
		scope       []byte
		scopeSource string
	)
	err := s.pool.QueryRow(ctx, `SELECT document, client_name, valid_from, valid_until, scope, scope_source
		FROM harness.authorizations WHERE attest_signoff_id = $1`, signoffID).Scan(&doc, &client, &from, &until, &scope, &scopeSource)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthorizationSubject{}, errors.New("no authorization references this sign-off")
	}
	if err != nil {
		return AuthorizationSubject{}, fmt.Errorf("load the attested authorization: %w", err)
	}
	sum := sha256.Sum256(doc)
	scopeSHA := ""
	if scopeSource == ScopeFromUpload {
		if scopeSHA, err = storedScopeDigest(scope); err != nil {
			return AuthorizationSubject{}, err
		}
	}
	return authorizationSubject(hex.EncodeToString(sum[:]), client, from, until, scopeSHA), nil
}

// storedScopeDigest recomputes a stored scope's digest from its JSON.
func storedScopeDigest(raw []byte) (string, error) {
	t, err := sandbox.ParseTargetScope(raw)
	if err != nil {
		return "", fmt.Errorf("the stored scope is unreadable: %w", err)
	}
	digest, _, err := ScopeDigest(t)
	return digest, err
}

// authorizationScopeSubjectFor recomputes a late scope's attestation from the
// authorization it was recorded on: its stored bytes and its stored scope.
func (s *Signoffs) authorizationScopeSubjectFor(ctx context.Context, signoffID int64) (AuthorizationScopeSubject, error) {
	var (
		id    int64
		doc   []byte
		scope []byte
	)
	err := s.pool.QueryRow(ctx, `SELECT id, document, scope FROM harness.authorizations WHERE scope_signoff_id = $1`, signoffID).Scan(&id, &doc, &scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthorizationScopeSubject{}, errors.New("no authorization's scope references this sign-off")
	}
	if err != nil {
		return AuthorizationScopeSubject{}, fmt.Errorf("load the authorization's scope: %w", err)
	}
	sum := sha256.Sum256(doc)
	scopeSHA, err := storedScopeDigest(scope)
	if err != nil {
		return AuthorizationScopeSubject{}, err
	}
	return AuthorizationScopeSubject{AuthorizationID: id, DocumentSHA256: hex.EncodeToString(sum[:]), ScopeSHA256: scopeSHA}, nil
}

// checkStoredAnchor checks a statement's anchor names a sealed audit row by
// its stored hash. An empty anchor names none.
func checkStoredAnchor(ctx context.Context, q rowQuerier, stmt attest.Statement) error {
	if stmt.ChainRowID == 0 {
		if stmt.ChainHead != "" {
			return errors.New("chain_head is set without chain_row_id")
		}
		return nil
	}
	hash, err := sealedRowHash(ctx, q, stmt.ChainRowID)
	if err != nil {
		return err
	}
	if hash != stmt.ChainHead {
		return fmt.Errorf("sealed audit row %d now hashes to %s, not the signed %s", stmt.ChainRowID, hash, stmt.ChainHead)
	}
	return nil
}
