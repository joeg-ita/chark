-- Images of containers downloaded from a registry.
ALTER TABLE scans
    ADD COLUMN image_ref    text NOT NULL DEFAULT '',
    ADD COLUMN image_digest text NOT NULL DEFAULT '',
    DROP CONSTRAINT scans_kind_check,
    DROP CONSTRAINT scans_check1,
    ADD CONSTRAINT scans_kind_check CHECK (kind IN ('file', 'directory', 'git', 'image')),
    ADD CONSTRAINT scans_origin CHECK ((kind = 'git') = (git_url <> '') AND (kind = 'image') = (image_ref <> '')
        AND (kind IN ('git', 'image')) = (upload = ''));
