-- Operator identity and the signed-artifact store, the ground for
-- non-repudiable sign-off. Operators are the humans who approve actions;
-- operator_keys are the Ed25519 public keys that speak for them (enrolled with
-- proof of possession, never deleted, only revoked, so sign-offs made under an
-- old key stay verifiable); signoffs holds the exact canonical bytes that were
-- signed together with the DSSE envelope over them.
CREATE TABLE IF NOT EXISTS harness.operators (
    id           BIGSERIAL   PRIMARY KEY,
    handle       TEXT        NOT NULL UNIQUE,
    display_name TEXT        NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at  TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS harness.operator_keys (
    id                BIGSERIAL   PRIMARY KEY,
    operator_id       BIGINT      NOT NULL REFERENCES harness.operators(id) ON DELETE RESTRICT,
    alg               TEXT        NOT NULL,
    public_key        BYTEA       NOT NULL,
    key_id            TEXT        NOT NULL UNIQUE,
    label             TEXT        NOT NULL DEFAULT '',
    enrolled_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at        TIMESTAMPTZ,
    revoke_reason     TEXT        NOT NULL DEFAULT '',
    compromised_since TIMESTAMPTZ
);
-- statement is BYTEA, not JSONB: JSONB does not preserve the exact signed byte
-- form. statement_sha256 UNIQUE makes a replayed envelope a no-op by
-- construction.
CREATE TABLE IF NOT EXISTS harness.signoffs (
    id               BIGSERIAL   PRIMARY KEY,
    kind             TEXT        NOT NULL,
    engagement_id    BIGINT      REFERENCES harness.engagements(id) ON DELETE CASCADE,
    subject          JSONB       NOT NULL,
    statement        BYTEA       NOT NULL,
    statement_sha256 TEXT        NOT NULL UNIQUE,
    envelope         JSONB       NOT NULL,
    operator_id      BIGINT      NOT NULL REFERENCES harness.operators(id),
    key_id           TEXT        NOT NULL,
    chain_head       TEXT        NOT NULL DEFAULT '',
    chain_row_id     BIGINT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'operator_keys_alg_check') THEN
        ALTER TABLE harness.operator_keys
            ADD CONSTRAINT operator_keys_alg_check CHECK (alg IN ('ed25519'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS operator_keys_operator_idx ON harness.operator_keys (operator_id);
CREATE INDEX IF NOT EXISTS signoffs_engagement_idx ON harness.signoffs (engagement_id);
