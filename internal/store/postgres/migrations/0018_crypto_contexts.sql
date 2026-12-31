-- What the administrators of a project say about its cryptography that the code cannot say: see
-- api.CryptoContext. It counts whenever a result is read.
CREATE TABLE crypto_contexts (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name       text NOT NULL CHECK (name <> '' AND length(name) <= 64),
    data       json NOT NULL,
    created_by uuid REFERENCES users ON DELETE SET NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, name)
);
