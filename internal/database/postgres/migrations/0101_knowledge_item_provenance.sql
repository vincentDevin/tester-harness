-- Fetched documentation keeps its provenance on the knowledge item: the feed
-- source, the URL it was fetched from and when. Filesystem items leave these
-- blank, so their file_path remains the identity. A fetched page is unique per
-- source URL, which lets a re-pull update the existing row instead of
-- duplicating it.
ALTER TABLE harness.knowledge_items ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
ALTER TABLE harness.knowledge_items ADD COLUMN IF NOT EXISTS source_url TEXT NOT NULL DEFAULT '';
ALTER TABLE harness.knowledge_items ADD COLUMN IF NOT EXISTS fetched_at TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS knowledge_items_source_url_key
    ON harness.knowledge_items (source_url)
    WHERE source_url <> '';
