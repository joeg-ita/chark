-- What the administrators of a project say about its vulnerabilities: OpenVEX documents, applied
-- to the scans that start after they are saved.
CREATE TABLE vex_documents (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name       text NOT NULL CHECK (name <> '' AND length(name) <= 64),
    data       json NOT NULL,
    statements integer NOT NULL,
    created_by uuid REFERENCES users ON DELETE SET NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, name)
);
