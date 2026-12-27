-- The policies of a project, in Rego: they decide whether a scan is acceptable.
CREATE TABLE policies (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name       text NOT NULL CHECK (name <> '' AND length(name) <= 64),
    rego       text NOT NULL,
    created_by uuid REFERENCES users ON DELETE SET NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, name)
);
