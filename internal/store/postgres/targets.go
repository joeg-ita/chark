package postgres

import (
	"context"
	"errors"

	"github.com/joeg-ita/chark/internal/store"
)

const selectTarget = `SELECT t.id::text, t.project_id::text, t.slug, t.name, t.repo_url, t.repo_ref, t.repo_key, t.created_at,
		coalesce(s.id::text, '') AS last_scan_id, coalesce(s.status, '') AS last_scan_status, s.created_at AS last_scan_at
	FROM targets t LEFT JOIN LATERAL (SELECT * FROM scans WHERE target_id = t.id ORDER BY seq DESC LIMIT 1) s ON true
	WHERE t.project_id = $1`

const insertTarget = `INSERT INTO targets (project_id, slug, name, repo_url, repo_ref, repo_key, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`

func (q queries) CreateTarget(ctx context.Context, t store.Target) (store.Target, error) {
	if err := q.exec(ctx, insertTarget, t.ProjectID, t.Slug, t.Name, t.RepoURL, t.RepoRef, t.RepoKey, t.CreatedAt); err != nil {
		return t, err
	}
	return q.Target(ctx, t.ProjectID, t.Slug)
}

func (q queries) EnsureTarget(ctx context.Context, t store.Target) (out store.Target, created bool, err error) {
	tag, err := q.db.Exec(ctx, insertTarget+` ON CONFLICT (project_id, slug) DO NOTHING`, t.ProjectID, t.Slug, t.Name, t.RepoURL, t.RepoRef, t.RepoKey, t.CreatedAt)
	if err != nil {
		return t, false, translate(err)
	}
	out, err = q.Target(ctx, t.ProjectID, t.Slug)
	return out, tag.RowsAffected() > 0, err
}

func (q queries) Target(ctx context.Context, projectID, slug string) (store.Target, error) {
	return one[store.Target](ctx, q, selectTarget+` AND t.slug = $2`, projectID, slug)
}

func (q queries) TargetByRepo(ctx context.Context, projectID, key, ref string) (store.Target, error) {
	return one[store.Target](ctx, q, selectTarget+` AND t.repo_key = $2 AND $2 <> '' ORDER BY t.repo_ref = $3 DESC, t.created_at, t.slug LIMIT 1`, projectID, key, ref)
}

func (q queries) ListTargets(ctx context.Context, projectID string, page store.Page) ([]store.Target, error) {
	return many[store.Target](ctx, q, selectTarget+` AND t.slug COLLATE "C" > $2 ORDER BY t.slug COLLATE "C" LIMIT $3`, projectID, page.After, page.Size())
}

func (q queries) UpdateTarget(ctx context.Context, t store.Target) (store.Target, error) {
	if err := q.exec(ctx, `UPDATE targets SET name = $3, repo_url = $4, repo_ref = $5, repo_key = $6 WHERE project_id = $1 AND slug = $2`,
		t.ProjectID, t.Slug, t.Name, t.RepoURL, t.RepoRef, t.RepoKey); err != nil {
		return t, err
	}
	return q.Target(ctx, t.ProjectID, t.Slug)
}

func (q queries) DeleteTarget(ctx context.Context, projectID, slug string) error {
	return q.tx(ctx, func(q queries) error {
		// The lock keeps new scans of the target out until the end.
		var id string
		if err := q.db.QueryRow(ctx, `SELECT id::text FROM targets WHERE project_id = $1 AND slug = $2 FOR UPDATE`, projectID, slug).Scan(&id); err != nil {
			return translate(err)
		}
		err := q.exec(ctx, `DELETE FROM targets WHERE id = $1 AND NOT EXISTS (
			SELECT 1 FROM scans WHERE target_id = $1 AND status IN ('queued', 'running'))`, id)
		if errors.Is(err, store.ErrNotFound) {
			return store.ErrActive
		}
		return err
	})
}
