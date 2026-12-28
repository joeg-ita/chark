-- What the last result of each target contains, to look for it across the projects. It is made
-- from the results, by the servers: it can be deleted at any time and it will be made again.
CREATE TABLE scan_index (
    target_id uuid PRIMARY KEY REFERENCES targets ON DELETE CASCADE,
    scan_id   uuid NOT NULL REFERENCES scans ON DELETE CASCADE,
    format    int NOT NULL,
    readable  boolean NOT NULL, -- false: the result could not be read
    unchecked boolean NOT NULL  -- true: for something there was no vulnerability data
);
CREATE INDEX scan_index_scan ON scan_index (scan_id);

CREATE TABLE index_components (
    target_id   uuid NOT NULL REFERENCES scan_index ON DELETE CASCADE,
    ecosystem   text NOT NULL,
    name        text NOT NULL, -- group:name
    version     text NOT NULL,
    short       text NOT NULL, -- without the group
    purl        text NOT NULL,
    development boolean NOT NULL,
    PRIMARY KEY (target_id, ecosystem, name, version)
);
CREATE INDEX index_components_name ON index_components (lower(name) text_pattern_ops);
CREATE INDEX index_components_short ON index_components (lower(short) text_pattern_ops);

CREATE TABLE index_vulnerabilities (
    target_id   uuid NOT NULL REFERENCES scan_index ON DELETE CASCADE,
    id          text NOT NULL,
    ecosystem   text NOT NULL,
    component   text NOT NULL,
    version     text NOT NULL,
    names       text[] NOT NULL, -- id and aliases, lower case
    severity    text NOT NULL,
    exploited   boolean NOT NULL,
    fixed       text[] NOT NULL,
    development boolean NOT NULL,
    status      text NOT NULL, -- of the assessment, '' if there is none
    PRIMARY KEY (target_id, id, ecosystem, component, version)
);
CREATE INDEX index_vulnerabilities_names ON index_vulnerabilities USING gin (names);
