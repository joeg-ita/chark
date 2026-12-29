-- How a user logs in was told by an empty password: now there are two ways without one.
ALTER TABLE users ADD COLUMN login text;
UPDATE users SET login = CASE WHEN password_hash = '' THEN 'oidc' ELSE 'password' END;
ALTER TABLE users
    ALTER COLUMN login SET NOT NULL,
    ADD CONSTRAINT users_login CHECK (login IN ('password', 'oidc', 'ldap')),
    ADD CONSTRAINT users_login_password CHECK ((login = 'password') = (password_hash <> ''));
-- Who a person is for the OIDC provider or, with the issuer "ldap", for the directory.
ALTER TABLE users RENAME COLUMN oidc_issuer TO identity_issuer;
ALTER TABLE users RENAME COLUMN oidc_subject TO identity_subject;

ALTER TABLE users
    DROP CONSTRAINT users_global_role_check,
    ADD CONSTRAINT users_global_role_check CHECK (global_role IN ('system-admin', 'security-admin', 'user-admin', 'auditor'));

-- The groups of each user, as they were when the provider or the directory was last asked.
CREATE TABLE user_groups (
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    source  text NOT NULL CHECK (source IN ('oidc', 'ldap')),
    name    text NOT NULL CHECK (name <> '' AND length(name) <= 500),
    PRIMARY KEY (user_id, source, name)
);
CREATE INDEX user_groups_name ON user_groups (source, name);

-- What the groups can do. A group is only a name: it needs no user to have a role.
CREATE TABLE group_roles (
    source text NOT NULL CHECK (source IN ('oidc', 'ldap')),
    name   text NOT NULL CHECK (name <> '' AND length(name) <= 500),
    role   text NOT NULL CHECK (role IN ('system-admin', 'security-admin', 'user-admin', 'auditor')),
    PRIMARY KEY (source, name)
);
CREATE TABLE group_memberships (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    source     text NOT NULL CHECK (source IN ('oidc', 'ldap')),
    name       text NOT NULL CHECK (name <> '' AND length(name) <= 500),
    role       text NOT NULL CHECK (role IN ('project-admin', 'scanner', 'viewer')),
    PRIMARY KEY (project_id, source, name)
);
CREATE INDEX group_memberships_name ON group_memberships (source, name);
