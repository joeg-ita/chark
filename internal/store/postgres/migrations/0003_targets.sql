-- What a project contains: repositories and artifacts, each with its own scans.
CREATE TABLE targets (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    slug       text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name       text NOT NULL CHECK (name <> '' AND length(name) <= 255),
    -- The repository, if it is one. The key is the same for the ways of writing one URL.
    repo_url   text NOT NULL DEFAULT '',
    repo_ref   text NOT NULL DEFAULT '',
    repo_key   text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL,
    UNIQUE (project_id, slug),
    UNIQUE (project_id, id),
    CHECK ((repo_url = '') = (repo_key = '') AND (repo_url <> '' OR repo_ref = ''))
);
CREATE INDEX targets_repo ON targets (project_id, repo_key) WHERE repo_key <> '';

ALTER TABLE scans RENAME COLUMN target TO name;
ALTER TABLE scans ADD COLUMN target_id uuid;

-- The scans already there are grouped by the name of what they scanned.
CREATE FUNCTION pg_temp.slug(name text) RETURNS text LANGUAGE sql AS $$
    SELECT coalesce(nullif(trim(BOTH '-' FROM left(trim(BOTH '-' FROM regexp_replace(lower(name), '[^a-z0-9]+', '-', 'g')), 63)), ''), 'target')
$$;
INSERT INTO targets (project_id, slug, name, repo_url, repo_key, created_at)
SELECT project_id, pg_temp.slug(name), min(name), url, regexp_replace(regexp_replace(url, '^https://', ''), '(\.git)?/*$', ''), min(created_at)
FROM (SELECT project_id, name, created_at,
        -- Only if they are all of the same repository.
        CASE WHEN min(git_url) OVER w = max(git_url) OVER w THEN git_url ELSE '' END AS url
    FROM scans WINDOW w AS (PARTITION BY project_id, pg_temp.slug(name))) s
GROUP BY project_id, pg_temp.slug(name), url;
UPDATE scans SET target_id = t.id FROM targets t WHERE t.project_id = scans.project_id AND t.slug = pg_temp.slug(scans.name);
DROP FUNCTION pg_temp.slug(text);

ALTER TABLE scans ALTER COLUMN target_id SET NOT NULL;
ALTER TABLE scans ADD FOREIGN KEY (project_id, target_id) REFERENCES targets (project_id, id) ON DELETE CASCADE;
CREATE INDEX scans_target ON scans (target_id, seq);
