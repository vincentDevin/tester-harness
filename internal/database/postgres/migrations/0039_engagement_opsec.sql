-- Per-engagement opsec posture preset ('' = none set). The effective posture
-- for a call is the strictest of the engagement's, its role's and the client
-- role's; a global posture supersedes all of them.
ALTER TABLE harness.engagements
    ADD COLUMN IF NOT EXISTS opsec TEXT NOT NULL DEFAULT '';
