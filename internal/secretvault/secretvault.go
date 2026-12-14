// Package secretvault stores secrets captured during an engagement as typed,
// encrypted evidence. Only ciphertext is persisted, every surface lists
// metadata rather than values, use is gated by the signed Rules of Engagement
// and an operator approval, and close-out destroys (zeroises) the ciphertext
// with a hash-chained record.
package secretvault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"
)

// Secret kinds.
const (
	KindPassword         = "password"
	KindToken            = "token"
	KindAPIKey           = "api_key"
	KindPrivateKey       = "private_key"
	KindSessionCookie    = "session_cookie"
	KindConnectionString = "connection_string"
	KindOther            = "other"
)

// Kinds lists every captured-secret kind.
var Kinds = []string{KindPassword, KindToken, KindAPIKey, KindPrivateKey, KindSessionCookie, KindConnectionString, KindOther}

// Statuses.
const (
	StatusActive    = "active"
	StatusDestroyed = "destroyed"
)

// RuleUse is the approval rule for using a captured secret.
const RuleUse = "captured_secret_use"

// Placeholder is the command token replaced with the secret's env reference.
const Placeholder = "{{captured_secret}}"

const (
	maxValueBytes = 64 << 10
	maxLabel      = 200
	maxSource     = 200
	maxNote       = 500
)

// ValidKind reports whether kind is a captured-secret kind.
func ValidKind(kind string) bool {
	for _, k := range Kinds {
		if kind == k {
			return true
		}
	}
	return false
}

// Secret is the metadata of one captured secret; it never carries a value.
type Secret struct {
	ID           int64      `json:"id"`
	EngagementID int64      `json:"engagement_id"`
	Kind         string     `json:"kind"`
	Label        string     `json:"label"`
	Source       string     `json:"source,omitempty"`
	Status       string     `json:"status"`
	Note         string     `json:"note,omitempty"`
	UseCount     int64      `json:"use_count"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	DestroyedAt  *time.Time `json:"destroyed_at,omitempty"`
}

// Sealed is a secret's metadata plus its encrypted payload. It never crosses
// the tool boundary.
type Sealed struct {
	Secret
	KeyID      string
	Nonce      []byte
	Ciphertext []byte
}

// CaptureInput registers a captured secret.
type CaptureInput struct {
	EngagementID int64
	Kind         string
	Label        string
	Value        string
	Source       string
}

// Result is one secret's close-out outcome.
type Result struct {
	SecretID int64  `json:"secret_id"`
	Kind     string `json:"kind"`
	Label    string `json:"label"`
	Status   string `json:"status"`
	Note     string `json:"note,omitempty"`
}

// DestroyReport is the captured-secret destruction report for an engagement.
type DestroyReport struct {
	EngagementID int64    `json:"engagement_id"`
	Total        int      `json:"total"`
	Destroyed    int      `json:"destroyed"`
	Outstanding  int      `json:"outstanding"`
	Secrets      []Result `json:"secrets"`
}

// Store persists encrypted secrets and writes their lifecycle events in the
// same transaction as each change.
type Store interface {
	Create(ctx context.Context, in Sealed) (Secret, error)
	Get(ctx context.Context, id int64) (Sealed, error)
	ListByEngagement(ctx context.Context, engagementID int64) ([]Secret, error)
	Destroy(ctx context.Context, id int64, at time.Time, note string) (Secret, error)
	MarkUsed(ctx context.Context, id int64, approvalID *int64, tool string, at time.Time) (Secret, error)
	RecordDestroyReport(ctx context.Context, engagementID int64, report DestroyReport) error
}

// ErrNotFound is returned for an unknown or foreign secret.
var ErrNotFound = errors.New("captured secret not found")

// Service captures, reveals and destroys secrets.
type Service struct {
	store Store
	key   []byte
	keyID string
	now   func() time.Time
	log   *zap.Logger
}

// New builds the vault for a 32-byte key. keyID names the instance key the
// ciphertext is bound to; a rotation leaves old secrets unreadable rather than
// silently decrypting with the wrong key.
func New(store Store, key []byte, keyID string, logger *zap.Logger) (*Service, error) {
	if store == nil {
		return nil, errors.New("secret vault: a store is required")
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("secret vault: key must be 32 bytes, got %d", len(key))
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Service{store: store, key: append([]byte(nil), key...), keyID: strings.TrimSpace(keyID), now: time.Now, log: logger}, nil
}

func aad(id, engagementID int64, kind, label string) []byte {
	return []byte(fmt.Sprintf("captured-secret:v1|%d|%d|%s|%s", id, engagementID, kind, label))
}

func (s *Service) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, fmt.Errorf("secret vault: cipher: %w", err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secret vault: GCM: %w", err)
	}
	return g, nil
}

func cleanInput(in CaptureInput) (CaptureInput, error) {
	in.Kind = strings.TrimSpace(in.Kind)
	if in.EngagementID <= 0 {
		return in, errors.New("a captured secret needs an engagement")
	}
	if !ValidKind(in.Kind) {
		return in, fmt.Errorf("unknown secret kind %q (use %s)", in.Kind, strings.Join(Kinds, ", "))
	}
	if in.Value == "" || len(in.Value) > maxValueBytes {
		return in, fmt.Errorf("secret value is required and at most %d bytes", maxValueBytes)
	}
	in.Label = strings.TrimSpace(in.Label)
	if in.Label == "" || len(in.Label) > maxLabel {
		return in, errors.New("secret label is required and at most 200 bytes")
	}
	in.Source = strings.TrimSpace(in.Source)
	if len(in.Source) > maxSource {
		return in, errors.New("secret source is at most 200 bytes")
	}
	return in, nil
}

// Capture encrypts a secret and stores only its ciphertext and metadata.
func (s *Service) Capture(ctx context.Context, in CaptureInput) (Secret, error) {
	if s == nil || s.store == nil {
		return Secret{}, errors.New("secret vault is not configured")
	}
	in, err := cleanInput(in)
	if err != nil {
		return Secret{}, err
	}
	g, err := s.gcm()
	if err != nil {
		return Secret{}, err
	}
	now := s.now().UTC()
	// Seal with a row id-independent AAD; the id is part of the stored
	// metadata but binding it here would require two inserts. The engagement,
	// kind and label are bound into the ciphertext instead.
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Secret{}, fmt.Errorf("secret vault: nonce: %w", err)
	}
	ct := g.Seal(nil, nonce, []byte(in.Value), aad(0, in.EngagementID, in.Kind, in.Label))
	sec, err := s.store.Create(ctx, Sealed{
		Secret:     Secret{EngagementID: in.EngagementID, Kind: in.Kind, Label: in.Label, Source: in.Source, Status: StatusActive, CreatedAt: now},
		KeyID:      s.keyID,
		Nonce:      nonce,
		Ciphertext: ct,
	})
	if err != nil {
		return Secret{}, err
	}
	s.log.Info("Captured secret encrypted and recorded",
		zap.Int64("engagement_id", sec.EngagementID), zap.Int64("secret_id", sec.ID), zap.String("kind", sec.Kind))
	return sec, nil
}

// ListForEngagement lists secret metadata for an engagement, never a value.
func (s *Service) ListForEngagement(ctx context.Context, engagementID int64) ([]Secret, error) {
	if s == nil || s.store == nil {
		return nil, errors.New("secret vault is not configured")
	}
	return s.store.ListByEngagement(ctx, engagementID)
}

// Describe returns one secret's metadata after checking engagement ownership.
func (s *Service) Describe(ctx context.Context, engagementID, id int64) (Secret, error) {
	if s == nil || s.store == nil {
		return Secret{}, errors.New("secret vault is not configured")
	}
	sealed, err := s.store.Get(ctx, id)
	if err != nil {
		return Secret{}, err
	}
	if sealed.EngagementID != engagementID {
		return Secret{}, ErrNotFound
	}
	return sealed.Secret, nil
}

// Reveal decrypts one active secret after checking ownership and the key it
// was sealed with. The value is for an in-process executor only; it must never
// be logged, published, returned as tool output, or written to evidence.
func (s *Service) Reveal(ctx context.Context, engagementID, id int64) (string, error) {
	if s == nil || s.store == nil {
		return "", errors.New("secret vault is not configured")
	}
	sealed, err := s.store.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if sealed.EngagementID != engagementID {
		return "", ErrNotFound
	}
	if sealed.Status != StatusActive || len(sealed.Ciphertext) == 0 {
		return "", fmt.Errorf("captured secret %d is %s, not active", id, sealed.Status)
	}
	if sealed.KeyID != "" && s.keyID != "" && sealed.KeyID != s.keyID {
		return "", fmt.Errorf("captured secret %d was sealed with key %q, not this instance's key", id, sealed.KeyID)
	}
	g, err := s.gcm()
	if err != nil {
		return "", err
	}
	plain, err := g.Open(nil, sealed.Nonce, sealed.Ciphertext, aad(0, sealed.EngagementID, sealed.Kind, sealed.Label))
	if err != nil {
		return "", fmt.Errorf("captured secret %d could not be decrypted: %w", id, err)
	}
	return string(plain), nil
}

// MarkUsed records that the secret was used under an approval, without the
// value.
func (s *Service) MarkUsed(ctx context.Context, engagementID, id int64, approvalID *int64, tool string) error {
	if s == nil || s.store == nil {
		return errors.New("secret vault is not configured")
	}
	sealed, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if sealed.EngagementID != engagementID {
		return ErrNotFound
	}
	_, err = s.store.MarkUsed(ctx, id, approvalID, tool, s.now().UTC())
	return err
}

func cleanNote(note string) string {
	note = strings.ReplaceAll(note, "\n", " ")
	note = strings.ReplaceAll(note, "\r", " ")
	if len(note) > maxNote {
		note = note[:maxNote] + "…"
	}
	return strings.TrimSpace(note)
}

// DestroyAll destroys every active captured secret of an engagement: the
// ciphertext and nonce are removed, the row is marked destroyed, and each
// destruction (and a summary report) is written on the chain. Failures are
// reported as outstanding and never abort the close.
func (s *Service) DestroyAll(ctx context.Context, engagementID int64) (DestroyReport, error) {
	if s == nil || s.store == nil {
		return DestroyReport{}, errors.New("secret vault is not configured")
	}
	secrets, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return DestroyReport{}, err
	}
	report := DestroyReport{EngagementID: engagementID, Secrets: make([]Result, 0, len(secrets))}
	for _, sec := range secrets {
		res := Result{SecretID: sec.ID, Kind: sec.Kind, Label: sec.Label, Status: sec.Status}
		if sec.Status == StatusDestroyed {
			report.Destroyed++
			report.Secrets = append(report.Secrets, res)
			continue
		}
		note := "destroyed at engagement close-out"
		destroyed, derr := s.store.Destroy(ctx, sec.ID, s.now().UTC(), note)
		if derr != nil {
			res.Status = StatusActive
			res.Note = cleanNote("destruction failed: " + derr.Error())
			report.Outstanding++
		} else {
			res.Status = StatusDestroyed
			res.Note = destroyed.Note
			report.Destroyed++
		}
		report.Secrets = append(report.Secrets, res)
	}
	report.Total = len(report.Secrets)
	if report.Total > 0 {
		if err := s.store.RecordDestroyReport(ctx, engagementID, report); err != nil {
			return report, err
		}
	}
	s.log.Info("Captured-secret close-out complete",
		zap.Int64("engagement_id", engagementID), zap.Int("total", report.Total),
		zap.Int("destroyed", report.Destroyed), zap.Int("outstanding", report.Outstanding))
	return report, nil
}
