-- The token is encrypted: the key is not in the database.
CREATE TABLE git_credentials (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    host       text NOT NULL CHECK (host <> '' AND length(host) <= 260),
    username   text NOT NULL CHECK (username <> '' AND length(username) <= 200),
    token      bytea NOT NULL,
    created_by uuid REFERENCES users ON DELETE SET NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, host)
);

CREATE TABLE scans (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    seq              bigint GENERATED ALWAYS AS IDENTITY UNIQUE, -- order of the queue and of the lists
    project_id       uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    -- Who asked for it, a user or an API key. No foreign key: the scan outlives them.
    created_by_kind  text NOT NULL,
    created_by_id    text NOT NULL,
    created_by_name  text NOT NULL,
    created_at       timestamptz NOT NULL,
    target           text NOT NULL CHECK (target <> '' AND length(target) <= 255),
    kind             text NOT NULL CHECK (kind IN ('file', 'directory', 'git')),
    upload           text NOT NULL DEFAULT '', -- file in the data directory, for file and directory
    sha256           text NOT NULL DEFAULT '',
    size             bigint NOT NULL DEFAULT 0,
    git_url          text NOT NULL DEFAULT '',
    git_ref          text NOT NULL DEFAULT '',
    git_commit       text NOT NULL DEFAULT '',
    options          jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(options) = 'object'),
    status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    error            text NOT NULL DEFAULT '',
    started_at       timestamptz,
    finished_at      timestamptz,
    -- The worker that runs the scan holds it until lease_until and keeps renewing it.
    attempts         integer NOT NULL DEFAULT 0,
    lease            text NOT NULL DEFAULT '',
    lease_until      timestamptz,
    cancel_requested boolean NOT NULL DEFAULT false,
    CHECK ((status = 'running') = (lease <> '') AND (status = 'running') = (lease_until IS NOT NULL)),
    CHECK ((kind = 'git') = (git_url <> '') AND (kind = 'git') = (upload = ''))
);
CREATE INDEX scans_project ON scans (project_id, seq);
CREATE INDEX scans_active ON scans (status, seq) WHERE status IN ('queued', 'running');

-- Apart, so that listing the scans does not read them.
CREATE TABLE scan_results (
    scan_id uuid PRIMARY KEY REFERENCES scans ON DELETE CASCADE,
    data    bytea NOT NULL -- chark-json, gzip
);
