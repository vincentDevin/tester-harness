-- Operator-owned standing rules that allow, ask about or deny a tool call or a
-- command inside one. Enabled rules are evaluated by ascending priority,
-- engagement-specific before global at equal priority, then by id; the first
-- match decides. NULL engagement_id applies a rule to every engagement.
-- Priority bands of the built-in defaults: deny 10, ask 20, allow 1000.
CREATE TABLE IF NOT EXISTS harness.intercept_rules (
    id            BIGSERIAL   PRIMARY KEY,
    name          TEXT        NOT NULL,
    enabled       BOOLEAN     NOT NULL DEFAULT true,
    priority      INTEGER     NOT NULL DEFAULT 100,
    engagement_id BIGINT      REFERENCES harness.engagements(id) ON DELETE CASCADE,
    match_type    TEXT        NOT NULL,          -- tool | argv | regex
    pattern       TEXT        NOT NULL,
    action        TEXT        NOT NULL,          -- allow | ask | deny
    reason        TEXT        NOT NULL DEFAULT '',
    built_in      BOOLEAN     NOT NULL DEFAULT false,
    created_by    TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'intercept_rules_match_type_check') THEN
        ALTER TABLE harness.intercept_rules
            ADD CONSTRAINT intercept_rules_match_type_check
            CHECK (match_type IN ('tool', 'argv', 'regex'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'intercept_rules_action_check') THEN
        ALTER TABLE harness.intercept_rules
            ADD CONSTRAINT intercept_rules_action_check
            CHECK (action IN ('allow', 'ask', 'deny'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'intercept_rules_priority_check') THEN
        ALTER TABLE harness.intercept_rules
            ADD CONSTRAINT intercept_rules_priority_check
            CHECK (priority BETWEEN 0 AND 1000000);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS intercept_rules_engagement_idx
    ON harness.intercept_rules (engagement_id)
    WHERE engagement_id IS NOT NULL;

-- Built-in defaults, seeded once: a default the operator deletes stays deleted.
INSERT INTO harness.intercept_rules (name, priority, match_type, pattern, action, reason, built_in, created_by)
SELECT v.name, v.priority, v.match_type, v.pattern, v.action, v.reason, true, 'built-in'
FROM (VALUES
    ('Delete the filesystem root', 10, 'regex',
     '(^|[\s;&|(])rm\s+(-\S+\s+)*/\*?(\s|[;&|)]|$)', 'deny',
     'Deletes the root filesystem.'),
    ('Disable the root-delete safeguard', 10, 'regex',
     '--no-preserve-root\b', 'deny',
     'Removes the safeguard against deleting the root filesystem.'),
    ('Format a filesystem', 10, 'regex',
     '(^|[\s;&|(/])mkfs(\.\w+)?(\s|$)', 'deny',
     'Formats a filesystem.'),
    ('Raw write to a disk device', 10, 'regex',
     '(^|[\s;&|(/])dd\s.*\bof=/dev/(sd|hd|vd|xvd|nvme|mmcblk|disk|md|dm-|mapper/)', 'deny',
     'Overwrites a disk device.'),
    ('Run a downloaded script', 10, 'regex',
     '\b(curl|wget)\b[^;&|]*\|\s*(sudo\s+)?(\S*/)?((ba|da|z|k)?sh|python[0-9.]*|perl|ruby)\b', 'deny',
     'Runs code fetched from the network without reading it first. Download it to a file, review it, then run the file.'),
    ('sqlmap OS, file or registry access', 20, 'regex',
     '\bsqlmap\b.*\s--(os-shell|os-pwn|os-cmd|os-bof|priv-esc|file-write|file-dest|reg-add|reg-del|reg-value|sql-shell)\b', 'ask',
     'Opens an operating-system, file-write or registry path on the target.'),
    ('Destructive SQL in a request', 20, 'regex',
     '(?i)(^|[^a-z0-9_]|%[0-9a-f]{2})((drop|truncate)(\s|\+|%20|/\*\*/)+(table|database|schema)|delete(\s|\+|%20|/\*\*/)+from)\b', 'ask',
     'Can destroy data on the target.'),
    ('Denial-of-service options', 20, 'regex',
     '--flood\b|--script[=\s]+\S*\bdos\b|\bslowhttptest\b', 'ask',
     'Can take the target down.'),
    ('Recon: nmap', 1000, 'argv', '["nmap"]', 'allow', ''),
    ('Recon: rustscan', 1000, 'argv', '["rustscan"]', 'allow', ''),
    ('Recon: ffuf', 1000, 'argv', '["ffuf"]', 'allow', ''),
    ('Recon: gobuster', 1000, 'argv', '["gobuster"]', 'allow', ''),
    ('Recon: dirb', 1000, 'argv', '["dirb"]', 'allow', ''),
    ('Recon: dirsearch', 1000, 'argv', '["dirsearch"]', 'allow', ''),
    ('Recon: feroxbuster', 1000, 'argv', '["feroxbuster"]', 'allow', ''),
    ('Recon: whatweb', 1000, 'argv', '["whatweb"]', 'allow', ''),
    ('Recon: wafw00f', 1000, 'argv', '["wafw00f"]', 'allow', ''),
    ('Recon: subfinder', 1000, 'argv', '["subfinder"]', 'allow', ''),
    ('Recon: amass', 1000, 'argv', '["amass"]', 'allow', ''),
    ('Recon: httpx', 1000, 'argv', '["httpx"]', 'allow', ''),
    ('Recon: katana', 1000, 'argv', '["katana"]', 'allow', ''),
    ('Recon: dnsx', 1000, 'argv', '["dnsx"]', 'allow', ''),
    ('Recon: whois', 1000, 'argv', '["whois"]', 'allow', ''),
    ('Recon: dig', 1000, 'argv', '["dig"]', 'allow', '')
) AS v(name, priority, match_type, pattern, action, reason)
WHERE NOT EXISTS (SELECT 1 FROM harness.intercept_rules WHERE built_in);
