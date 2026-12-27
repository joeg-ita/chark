-- A user with an empty password_hash logs in with the OIDC provider. The first login records
-- who they are for the provider; from then on the name they have there does not matter.
ALTER TABLE users
    ADD COLUMN oidc_issuer  text,
    ADD COLUMN oidc_subject text,
    ADD CONSTRAINT users_oidc_identity CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL)),
    ADD CONSTRAINT users_oidc_or_password CHECK (oidc_subject IS NULL OR password_hash = ''),
    ADD CONSTRAINT users_oidc_unique UNIQUE (oidc_issuer, oidc_subject);
