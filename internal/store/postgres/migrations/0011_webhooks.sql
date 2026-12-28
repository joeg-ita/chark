-- The services told when something gets worse in the targets of a project.
CREATE TABLE webhooks (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name       text NOT NULL CHECK (name <> '' AND length(name) <= 64),
    host       text NOT NULL,
    sealed     bytea NOT NULL, -- URL and secret, encrypted
    format     text NOT NULL,
    threshold  text NOT NULL,
    created_by uuid REFERENCES users ON DELETE SET NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, name)
);

-- The messages, saved together with the scan they speak of and sent later.
CREATE TABLE webhook_deliveries (
    id         text PRIMARY KEY,
    seq        bigint GENERATED ALWAYS AS IDENTITY,
    project_id uuid NOT NULL,
    webhook    text NOT NULL,
    body       bytea NOT NULL,
    created_at timestamptz NOT NULL,
    attempts   int NOT NULL DEFAULT 0,
    next_at    timestamptz, -- null when it is over
    ended_at   timestamptz,
    error      text NOT NULL DEFAULT '', -- of the last attempt
    CHECK ((next_at IS NULL) = (ended_at IS NOT NULL)),
    FOREIGN KEY (project_id, webhook) REFERENCES webhooks ON DELETE CASCADE
);
CREATE INDEX webhook_deliveries_next ON webhook_deliveries (next_at) WHERE next_at IS NOT NULL;
CREATE INDEX webhook_deliveries_webhook ON webhook_deliveries (project_id, webhook, seq);
