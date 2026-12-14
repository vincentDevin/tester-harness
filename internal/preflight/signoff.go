package preflight

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/config"
)

// checkOperatorSignature reports whether an enrolled operator key can sign:
// the accountability floor requires an operator signature, so without one no
// Rules of Engagement can be signed, no authorization attested and no held
// action decided.
func checkOperatorSignature(ctx context.Context, activeKeys func(context.Context) (int, error)) Check {
	const name = "operator-signature"
	n, err := activeKeys(ctx)
	switch {
	case err != nil:
		return Check{
			Name:   name,
			Status: StatusWarn,
			Detail: "the accountability floor requires operator signatures, but enrolled operator keys could not be counted: " + scrubSecrets(err.Error()),
			Remedy: "check the database is reachable and migrated",
		}
	case n == 0:
		return Check{
			Name:   name,
			Status: StatusWarn,
			Detail: "the accountability floor requires operator signatures, but no enabled operator has an active key, so no Rules of Engagement can be signed, no authorization attested and no held action decided",
			Remedy: "create an operator and enrol a key: POST /api/operators, then POST /api/operators/{id}/keys",
		}
	}
	return Check{Name: name, Status: StatusOK, Detail: fmt.Sprintf("only an operator signature puts Rules of Engagement in force, attests an authorization or decides a held action (%d active key(s))", n)}
}

// countActiveOperatorKeys counts the active keys of enabled operators.
func countActiveOperatorKeys(cfg *config.Config) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		dsn := resolveDSN(cfg)
		if dsn == "" {
			return 0, fmt.Errorf("no DSN configured")
		}
		cctx, cancel := context.WithTimeout(ctx, dbCheckTimeout)
		defer cancel()
		conn, err := pgx.Connect(cctx, dsn)
		if err != nil {
			return 0, err
		}
		defer func() { _ = conn.Close(cctx) }()
		var n int
		err = conn.QueryRow(cctx, `SELECT count(*) FROM harness.operator_keys k
			JOIN harness.operators o ON o.id = k.operator_id
			WHERE k.revoked_at IS NULL AND o.disabled_at IS NULL`).Scan(&n)
		return n, err
	}
}
