-- The policies of the server: every project must respect them, besides its own.
CREATE TABLE global_policies (
    name       text PRIMARY KEY CHECK (name <> '' AND length(name) <= 64),
    rego       text NOT NULL,
    created_by uuid REFERENCES users ON DELETE SET NULL,
    updated_at timestamptz NOT NULL
);

-- A violation that is accepted until a day, and why. It is only for the message that it quotes.
CREATE TABLE exceptions (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    target_id  uuid REFERENCES targets ON DELETE CASCADE,
    policy     text NOT NULL,
    global     boolean NOT NULL, -- of a policy of the server, not of one of the project
    message    text NOT NULL CHECK (message <> '' AND length(message) <= 1001),
    reason     text NOT NULL CHECK (reason <> '' AND length(reason) <= 2000),
    created_by uuid REFERENCES users ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);
CREATE INDEX exceptions_project ON exceptions (project_id);
