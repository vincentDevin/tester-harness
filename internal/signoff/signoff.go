// Package signoff puts a signed Rules of Engagement in force: it signs the
// engagement's draft, then brings the sessions bound to the engagement and its
// sandbox in line with what was signed.
package signoff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// Sessions updates the sessions bound to an engagement.
type Sessions interface {
	RebindEngagement(engagementID int64, st sandbox.EngagementState) int
}

// Policy is what a deployment requires of a sign-off.
type Policy struct {
	// RequireAuthorization refuses to sign unless an authorization in force is
	// attached to the engagement.
	RequireAuthorization bool
	// RequireSignature refuses the legacy attested sign-off: only a statement
	// signed by an enrolled operator key puts an RoE in force.
	RequireSignature bool
}

// Signer signs Rules of Engagement on the operator's behalf.
type Signer struct {
	roes     *pgdb.RoEs
	sessions Sessions
	recycle  func(ctx context.Context, engagementID int64)
	bus      events.Bus
	policy   Policy
	log      *zap.Logger
}

// New returns a Signer, or nil when there is no RoE store. recycle rebuilds
// an engagement's sandbox and may be nil (no per-engagement sandboxes).
func New(roes *pgdb.RoEs, sessions Sessions, recycle func(context.Context, int64), bus events.Bus, policy Policy, log *zap.Logger) *Signer {
	if roes == nil || sessions == nil {
		return nil
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &Signer{roes: roes, sessions: sessions, recycle: recycle, bus: bus, policy: policy, log: log}
}

// SignInput is an operator's sign-off: a signed statement envelope, or the
// legacy typed name and attestation.
type SignInput struct {
	Envelope    *attest.Envelope
	SignedBy    string
	Attestation string
}

// ErrUnavailable is returned when no Signer is configured.
var ErrUnavailable = errors.New("signing Rules of Engagement needs Postgres")

// Sign signs the engagement's open draft (see pgdb.RoEs.Sign). Then every
// session bound to the engagement takes the signed scope and stops being
// planned, the engagement's sandbox is rebuilt so its egress gateway follows
// the signed scope, and the sign-off lands in the audit log.
func (s *Signer) Sign(ctx context.Context, engagementID int64, in SignInput) (pgdb.SignedRoE, error) {
	if s == nil {
		return pgdb.SignedRoE{}, ErrUnavailable
	}
	out, err := s.roes.Sign(ctx, pgdb.SignRoEInput{
		EngagementID: engagementID, Envelope: in.Envelope, SignedBy: in.SignedBy, Attestation: in.Attestation,
		RequireAuthorization: s.policy.RequireAuthorization, RequireSignature: s.policy.RequireSignature,
		Audit: roeAudit,
	})
	if err != nil {
		return out, err
	}
	for _, ev := range out.Audited {
		s.publish(ev)
	}
	var scope sandbox.Scope
	if raw := out.Engagement.Scope; len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &scope); err != nil {
			return out, fmt.Errorf("signed scope: %w", err)
		}
	}
	st := out.Engagement.BindState()
	st.Scope = scope
	sessions := s.sessions.RebindEngagement(engagementID, st)
	if s.recycle != nil {
		s.recycle(ctx, engagementID)
	}
	s.log.Info("Rules of Engagement signed",
		zap.Int64("engagement_id", engagementID), zap.Int64("roe_id", out.RoE.ID), zap.Int("version", out.RoE.Version),
		zap.String("assurance", out.RoE.Assurance), zap.Bool("activated", out.Activated), zap.Int("rules", out.Rules),
		zap.Int("sessions", sessions))
	s.publish(events.ActivityEvent{
		Type: events.TypeRoEApplied, EngagementID: engagementID,
		Title:   fmt.Sprintf("Rules of Engagement v%d applied to %d session(s)", out.RoE.Version, sessions),
		Payload: map[string]any{"roe_id": out.RoE.ID, "version": out.RoE.Version, "sessions": sessions},
	})
	return out, nil
}

// roeAudit is the record of a sign-off, written in its transaction: the
// version it superseded, the sign-off itself, and the asset classes it set.
func roeAudit(out pgdb.SignedRoE) []events.ActivityEvent {
	engagementID := out.Engagement.ID
	var evs []events.ActivityEvent
	add := func(ev events.ActivityEvent) {
		ev.EngagementID, ev.Source, ev.Status = engagementID, events.SourceOperator, events.StatusCompleted
		evs = append(evs, ev)
	}
	if out.Superseded != nil {
		add(events.ActivityEvent{
			Type:  events.TypeRoESuperseded,
			Title: fmt.Sprintf("Rules of Engagement v%d superseded by v%d", out.Superseded.Version, out.RoE.Version),
			Payload: map[string]any{
				"roe_id": out.Superseded.ID, "version": out.Superseded.Version,
				"content_hash": out.Superseded.ContentHash, "superseded_by": out.RoE.ID,
			},
		})
	}
	payload := map[string]any{
		"roe_id": out.RoE.ID, "version": out.RoE.Version, "content_hash": out.RoE.ContentHash,
		"signed_by": out.RoE.SignedBy, "attestation": out.RoE.Attestation, "assurance": out.RoE.Assurance,
		"activated": out.Activated, "rules": out.Rules, "assets": out.Assets, "campaign": out.Campaign,
	}
	if doc, derr := roe.Parse(out.RoE.Document); derr == nil {
		if ov, oerr := doc.EffectiveOvertness(); oerr == nil {
			// The chosen overtness mode, its effective toggles and any covert
			// authorization are recorded on the hash-chained evidence log.
			payload["overtness_mode"] = ov.Mode
			payload["overtness"] = ov
		}
	}
	title := fmt.Sprintf("Rules of Engagement v%d attested by %s (unsigned)", out.RoE.Version, out.RoE.SignedBy)
	if sf := out.Signoff; sf != nil {
		payload["signoff_id"], payload["statement_sha256"], payload["key_id"] = sf.ID, sf.StatementSHA256, sf.KeyID
		title = fmt.Sprintf("Rules of Engagement v%d signed by %s with key %s", out.RoE.Version, out.RoE.SignedBy, attest.ShortKeyID(sf.KeyID))
	}
	add(events.ActivityEvent{Type: events.TypeRoESigned, TargetID: out.Engagement.TargetIDString(), Title: title, Payload: payload})
	if out.AssetsChanged {
		add(events.ActivityEvent{
			Type:    events.TypeAssetClassesChanged,
			Title:   fmt.Sprintf("Asset classes of engagement %d set by Rules of Engagement v%d", engagementID, out.RoE.Version),
			Payload: map[string]any{"count": out.Assets, "by": roe.CreatedBy(out.RoE.ID)},
		})
	}
	return evs
}

func (s *Signer) publish(ev events.ActivityEvent) {
	if s.bus == nil {
		return
	}
	ev.Source = events.SourceOperator
	ev.Status = events.StatusCompleted
	s.bus.Publish(ev)
}
