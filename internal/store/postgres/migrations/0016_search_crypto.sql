-- The cryptography that the last result of each target uses. The results are read again.
ALTER TABLE scan_index ADD COLUMN no_cryptography boolean NOT NULL DEFAULT false; -- true: nothing looked for it

CREATE TABLE index_crypto (
    target_id       uuid NOT NULL REFERENCES scan_index ON DELETE CASCADE,
    type            text NOT NULL, -- of the asset: algorithm, certificate, ...
    name            text NOT NULL,
    algorithm       text NOT NULL, -- of a certificate or a key
    quantum         text NOT NULL,
    fingerprint     text NOT NULL, -- SHA-256 of a certificate or of a public key, lower case
    component       text NOT NULL, -- who uses it, '' for the target itself
    version         text NOT NULL,
    library         text NOT NULL, -- what the code calls, '' if it is not known
    library_version text NOT NULL,
    names           text[] NOT NULL, -- what it is found by, lower case
    places          int NOT NULL,
    linked          boolean NOT NULL,
    development     boolean NOT NULL,
    PRIMARY KEY (target_id, type, name, algorithm, quantum, fingerprint, component, version, library, library_version)
);
CREATE INDEX index_crypto_fingerprint ON index_crypto (fingerprint) WHERE fingerprint <> '';
