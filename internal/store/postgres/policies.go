package postgres

import (
	"context"

	"github.com/joeg-ita/chark/internal/store"
)

func (q queries) SetPolicy(ctx context.Context, p store.Policy) error {
	if p.ProjectID == "" {
		return q.exec(ctx, `INSERT INTO global_policies (name, rego, created_by, updated_at) VALUES ($1, $2, nullif($3, '')::uuid, $4)
			ON CONFLICT (name) DO UPDATE SET rego = excluded.rego, created_by = excluded.created_by, updated_at = excluded.updated_at`,
			p.Name, p.Rego, p.CreatedBy, p.UpdatedAt)
	}
	return q.exec(ctx, `INSERT INTO policies (project_id, name, rego, created_by, updated_at) VALUES ($1, $2, $3, nullif($4, '')::uuid, $5)
		ON CONFLICT (project_id, name) DO UPDATE SET rego = excluded.rego, created_by = excluded.created_by, updated_at = excluded.updated_at`,
		p.ProjectID, p.Name, p.Rego, p.CreatedBy, p.UpdatedAt)
}

const createdByName = `coalesce(created_by::text, '') AS created_by, coalesce((SELECT username FROM users WHERE users.id = created_by), '') AS created_by_name`

func (q queries) ListPolicies(ctx context.Context, projectID string) ([]store.Policy, error) {
	if projectID == "" {
		return many[store.Policy](ctx, q, `SELECT '' AS project_id, name, rego, `+createdByName+`, updated_at FROM global_policies ORDER BY name COLLATE "C"`)
	}
	return many[store.Policy](ctx, q, `SELECT project_id::text, name, rego, `+createdByName+`, updated_at
		FROM policies WHERE project_id = $1 ORDER BY name COLLATE "C"`, projectID)
}

func (q queries) DeletePolicy(ctx context.Context, projectID, name string) error {
	return q.tx(ctx, func(q queries) error {
		if projectID == "" {
			if err := q.exec(ctx, `DELETE FROM global_policies WHERE name = $1`, name); err != nil {
				return err
			}
			_, err := q.db.Exec(ctx, `DELETE FROM exceptions WHERE global AND policy = $1`, name)
			return translate(err)
		}
		if err := q.exec(ctx, `DELETE FROM policies WHERE project_id = $1 AND name = $2`, projectID, name); err != nil {
			return err
		}
		_, err := q.db.Exec(ctx, `DELETE FROM exceptions WHERE NOT global AND project_id = $1 AND policy = $2`, projectID, name)
		return translate(err)
	})
}

const exceptionCols = `id::text, project_id::text, coalesce(target_id::text, '') AS target_id,
	coalesce((SELECT slug FROM targets WHERE targets.id = target_id), '') AS target, policy, global, message, reason, ` + createdByName + `, created_at, expires_at`

func (q queries) CreateException(ctx context.Context, e store.Exception) (store.Exception, error) {
	return one[store.Exception](ctx, q, `INSERT INTO exceptions (project_id, target_id, policy, global, message, reason, created_by, created_at, expires_at)
		VALUES ($1, nullif($2, '')::uuid, $3, $4, $5, $6, nullif($7, '')::uuid, $8, $9) RETURNING `+exceptionCols,
		e.ProjectID, e.TargetID, e.Policy, e.Global, e.Message, e.Reason, e.CreatedBy, e.CreatedAt, e.ExpiresAt)
}

func (q queries) ListExceptions(ctx context.Context, projectID string) ([]store.Exception, error) {
	return many[store.Exception](ctx, q, `SELECT `+exceptionCols+` FROM exceptions WHERE project_id = $1 ORDER BY expires_at DESC, id`, projectID)
}

func (q queries) DeleteException(ctx context.Context, projectID, id string) (store.Exception, error) {
	return one[store.Exception](ctx, q, `DELETE FROM exceptions WHERE project_id = $1 AND id = $2 RETURNING `+exceptionCols, projectID, id)
}
