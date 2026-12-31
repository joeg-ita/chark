-- The certificates and the keys that the last result of each target has, to say who trusts whom.
-- The results are read again.
CREATE TABLE index_trust (
    target_id     uuid NOT NULL REFERENCES scan_index ON DELETE CASCADE,
    asset         text NOT NULL,
    role          text NOT NULL, -- private, public, certificate
    key           text NOT NULL, -- SHA-256 of the public key, '' if it is not known
    certificate   text NOT NULL, -- SHA-256, '' for a key
    name          text NOT NULL,
    algorithm     text NOT NULL, -- of the key
    quantum       text NOT NULL,
    subject       text NOT NULL,
    issuer        text NOT NULL,
    key_id        text NOT NULL,
    issuer_key_id text NOT NULL,
    ca            boolean NOT NULL,
    not_after     timestamptz,
    location      text NOT NULL, -- the first
    places        int NOT NULL,
    encrypted     boolean NOT NULL,
    development   boolean NOT NULL,
    -- What it takes to check the signatures: see model.CertificateProof.
    spki          bytea NOT NULL,
    scheme        text NOT NULL,
    hash          text NOT NULL,
    digest        bytea NOT NULL,
    signature     bytea NOT NULL,
    PRIMARY KEY (target_id, asset)
);
CREATE INDEX index_trust_certificate ON index_trust (certificate) WHERE certificate <> '';
