package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// ErrOutsideAuthorization is a scope that reaches outside the client
// authorization's machine-checked scope.
var ErrOutsideAuthorization = errors.New("the scope reaches outside client authorization")

// Admits reports whether an engagement scope stays inside the authorization's
// machine-checked scope, naming the first entry that does not. An
// authorization without one admits any scope, and so does a planned
// engagement that names no targets yet: nothing reaches the target until its
// RoE is signed, and signing checks the RoE's scope.
func (a Authorization) Admits(s sandbox.Scope, planned bool) error {
	if a.Scope == nil || (planned && s.IsEmpty()) {
		return nil
	}
	if err := s.Within(*a.Scope); err != nil {
		return fmt.Errorf("%w %d: %w", ErrOutsideAuthorization, a.ID, err)
	}
	return nil
}

func loadAuthorization(ctx context.Context, q rowQuerier, id int64) (Authorization, error) {
	rec, err := scanAuthorization(q.QueryRow(ctx, `SELECT `+authorizationColumns+` FROM harness.authorizations WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Authorization{}, fmt.Errorf("authorization %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Authorization{}, fmt.Errorf("get authorization %d: %w", id, err)
	}
	return rec, nil
}

// AuthorizationFit is how a scope sits against the engagement's attached
// authorization, for the agent and the operator before signing.
type AuthorizationFit struct {
	AuthorizationID *int64 `json:"authorization_id"`
	// MachineChecked is false when no authorization is attached or it has no
	// structured scope: nothing checks the scope against what the client signed.
	MachineChecked bool `json:"machine_checked"`
	// Within is set only when machine-checked; Outside names what is not.
	Within  *bool  `json:"within_authorization,omitempty"`
	Outside string `json:"outside,omitempty"`
}

// FitAuthorization checks an RoE scope against the engagement's attached
// authorization, as signing will.
func (s *RoEs) FitAuthorization(ctx context.Context, engagementID int64, scope sandbox.Scope) (AuthorizationFit, error) {
	if s == nil {
		return AuthorizationFit{}, errRoEsUnconfigured
	}
	var fit AuthorizationFit
	err := s.pool.QueryRow(ctx, `SELECT authorization_id FROM harness.engagements WHERE id = $1`, engagementID).Scan(&fit.AuthorizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return fit, fmt.Errorf("engagement %d %w", engagementID, ErrNotFound)
	}
	if err != nil || fit.AuthorizationID == nil {
		return fit, err
	}
	auth, err := loadAuthorization(ctx, s.pool, *fit.AuthorizationID)
	if err != nil || auth.Scope == nil {
		return fit, err
	}
	fit.MachineChecked = true
	within := true
	if err := auth.Admits(scope, false); err != nil {
		within, fit.Outside = false, err.Error()
	}
	fit.Within = &within
	return fit, nil
}

// roeWithinAuthorization refuses an RoE whose scope reaches outside the
// attached authorization's machine-checked scope. The accountability floor
// requires the authorization to have one.
func roeWithinAuthorization(ctx context.Context, tx pgx.Tx, eng lockedEngagement, doc roe.Document, require bool) error {
	if eng.authorizationID == nil {
		return nil
	}
	auth, err := loadAuthorization(ctx, tx, *eng.authorizationID)
	if err != nil {
		return err
	}
	if auth.Scope == nil {
		if require {
			return fmt.Errorf("%w: authorization %d has no machine-checked scope; record its scope before signing (enforced by the accountability floor)", roe.ErrInvalid, auth.ID)
		}
		return nil
	}
	scope, err := doc.ParsedScope()
	if err != nil {
		return err
	}
	if err := auth.Admits(scope, false); err != nil {
		return fmt.Errorf("%w: %w", roe.ErrInvalid, err)
	}
	return nil
}
