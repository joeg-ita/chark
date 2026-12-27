-- The results are compared again with the vulnerability data when it changes. If the outcome is
-- another one it becomes a new scan, of the same content.
ALTER TABLE scans
    -- How many loads of the vulnerability data (vuln_loads) the result has seen, and when.
    ADD COLUMN vuln_version bigint NOT NULL DEFAULT 0,
    ADD COLUMN checked_at   timestamptz,
    -- The scan with the previous outcome. No foreign key: it may be deleted.
    ADD COLUMN recheck_of   text NOT NULL DEFAULT '',
    -- The seq of the scan that read the content: a recheck is not newer than the scans after it.
    ADD COLUMN recheck_seq  bigint,
    ADD CONSTRAINT scans_recheck CHECK ((recheck_of = '') = (recheck_seq IS NULL));
