CREATE TABLE IF NOT EXISTS harness.backend_context_budgets (
    backend     TEXT PRIMARY KEY,
    max_tokens  INT NOT NULL CHECK (max_tokens > 0),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
