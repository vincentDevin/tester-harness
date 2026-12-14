package postgres

import (
	"context"
	"fmt"
)

type BackendHealthStore struct {
	pool *Pool
}

func NewBackendHealthStore(pool *Pool) *BackendHealthStore {
	if pool == nil {
		return nil
	}
	return &BackendHealthStore{pool: pool}
}

func (s *BackendHealthStore) RecordSuccess(ctx context.Context, backend string) error {
	if s == nil {
		return nil
	}
	const q = `
		INSERT INTO harness.backend_health (backend, last_success_at, updated_at)
		VALUES ($1, now(), now())
		ON CONFLICT (backend) DO UPDATE SET
			last_success_at = EXCLUDED.last_success_at,
			last_error_at = NULL,
			last_error_code = NULL,
			last_error_msg = NULL,
			updated_at = now()
	`
	_, err := s.pool.Exec(ctx, q, backend)
	if err != nil {
		return fmt.Errorf("record success: %w", err)
	}
	return nil
}

func (s *BackendHealthStore) RecordError(ctx context.Context, backend string, status int, msg string) error {
	if s == nil {
		return nil
	}
	const q = `
		INSERT INTO harness.backend_health (backend, last_error_at, last_error_code, last_error_msg, updated_at)
		VALUES ($1, now(), $2, $3, now())
		ON CONFLICT (backend) DO UPDATE SET
			last_error_at = EXCLUDED.last_error_at,
			last_error_code = EXCLUDED.last_error_code,
			last_error_msg = EXCLUDED.last_error_msg,
			updated_at = now()
	`
	_, err := s.pool.Exec(ctx, q, backend, status, msg)
	if err != nil {
		return fmt.Errorf("record error: %w", err)
	}
	return nil
}

func (s *BackendHealthStore) ObserveCompletion(ctx context.Context, model string, status int, errMsg string) {
	if s == nil || model == "" {
		return
	}
	if status >= 200 && status < 300 {
		_ = s.RecordSuccess(ctx, model)
		return
	}
	_ = s.RecordError(ctx, model, status, errMsg)
}
