-- What a payload artifact's digest is a digest of. Builds recorded before
-- this hashed the generator's masked text output, which for a binary format
-- is not the artifact; builds from now on hash the artifact file itself.
ALTER TABLE harness.payload_artifacts ADD COLUMN IF NOT EXISTS digest_basis TEXT;
UPDATE harness.payload_artifacts SET digest_basis = 'generator_output'
 WHERE artifact_sha256 IS NOT NULL AND digest_basis IS NULL;
ALTER TABLE harness.payload_artifacts DROP CONSTRAINT IF EXISTS payload_artifacts_digest_basis_check;
ALTER TABLE harness.payload_artifacts ADD CONSTRAINT payload_artifacts_digest_basis_check
    CHECK ((artifact_sha256 IS NULL AND digest_basis IS NULL)
        OR (artifact_sha256 IS NOT NULL AND digest_basis IN ('artifact', 'generator_output')));
