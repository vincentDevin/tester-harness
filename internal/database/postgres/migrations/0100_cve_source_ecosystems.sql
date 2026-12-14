-- OSV is pulled as one export per ecosystem, and the store replaces a source's
-- facts on each import. A single 'osv' source would therefore make the 100+
-- CVEs that appear in more than one ecosystem drop each other's affected ranges
-- and severities every cycle, and would misattribute provenance. File each
-- ecosystem's records under its own source (osv-pypi, osv-go, ...); plain 'osv'
-- stays for a whole-body OSV import and for rows written before this split.
ALTER TABLE harness.cve_sources
    DROP CONSTRAINT IF EXISTS cve_sources_source_check;
ALTER TABLE harness.cve_sources
    ADD CONSTRAINT cve_sources_source_check
    CHECK (source = 'cve5' OR source = 'osv' OR source LIKE 'osv-%');
