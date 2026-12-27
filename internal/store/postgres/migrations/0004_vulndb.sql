-- A copy of the public databases of vulnerabilities; it can be emptied and loaded again.
CREATE TABLE vuln_feeds (
    name       text PRIMARY KEY, -- an ecosystem, kev or epss
    etag       text NOT NULL,
    updated_at timestamptz NOT NULL,
    checked_at timestamptz NOT NULL,
    records    bigint NOT NULL
);

CREATE TABLE vuln_advisories (
    ecosystem text NOT NULL,
    package   text NOT NULL,
    data      json NOT NULL
);
CREATE INDEX vuln_advisories_package ON vuln_advisories (ecosystem, package);

CREATE TABLE vuln_kev (
    cve        text PRIMARY KEY,
    added      text NOT NULL,
    due        text NOT NULL,
    ransomware boolean NOT NULL
);

CREATE TABLE vuln_epss (
    cve        text PRIMARY KEY,
    score      double precision NOT NULL,
    percentile double precision NOT NULL
);

-- How many vulnerabilities were found, by severity; NULL if they were not looked for.
ALTER TABLE scans ADD COLUMN vulnerabilities jsonb;
