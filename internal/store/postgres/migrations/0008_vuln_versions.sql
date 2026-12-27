-- The records keep their versions, to know what the server knew on a given date. The EPSS
-- scores do not: they all change every day.
ALTER TABLE vuln_advisories RENAME TO vuln_records;
ALTER TABLE vuln_records RENAME COLUMN ecosystem TO feed;
ALTER TABLE vuln_records RENAME COLUMN package TO key; -- a package or a CVE
ALTER TABLE vuln_records ADD COLUMN digest bytea, ADD COLUMN from_at timestamptz, ADD COLUMN to_at timestamptz; -- to_at is NULL for the current one
INSERT INTO vuln_records (feed, key, data)
    SELECT 'kev', cve, json_strip_nulls(json_build_object('added', added, 'due', nullif(due, ''), 'ransomware', nullif(ransomware, false))) FROM vuln_kev;
DROP TABLE vuln_kev;
-- When the data that is there was loaded is not known: the history starts now.
UPDATE vuln_records SET digest = sha256(convert_to(data::text, 'UTF8')), from_at = now();
ALTER TABLE vuln_records ALTER COLUMN digest SET NOT NULL, ALTER COLUMN from_at SET NOT NULL;
DROP INDEX vuln_advisories_package;
CREATE INDEX vuln_records_key ON vuln_records (key, feed);
CREATE INDEX vuln_records_feed ON vuln_records (feed) WHERE to_at IS NULL;

-- Each time that a feed was loaded.
CREATE TABLE vuln_loads (
    feed       text NOT NULL,
    at         timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    checked_at timestamptz NOT NULL,
    records    bigint NOT NULL,
    PRIMARY KEY (feed, at)
);
INSERT INTO vuln_loads SELECT name, now(), updated_at, checked_at, records FROM vuln_feeds WHERE name <> 'epss';
