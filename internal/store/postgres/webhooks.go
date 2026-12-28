package postgres

import (
	"context"
	"time"

	"github.com/joeg-ita/chark/internal/store"
)

const webhookCols = `project_id::text, name, host, sealed, format, threshold, coalesce(created_by::text, '') AS created_by,
	coalesce((SELECT username FROM users WHERE users.id = created_by), '') AS created_by_name, updated_at`

func (q queries) SetWebhook(ctx context.Context, w store.Webhook) error {
	return q.exec(ctx, `INSERT INTO webhooks (project_id, name, host, sealed, format, threshold, created_by, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, nullif($7, '')::uuid, $8)
		ON CONFLICT (project_id, name) DO UPDATE SET host = excluded.host, sealed = excluded.sealed, format = excluded.format,
			threshold = excluded.threshold, created_by = excluded.created_by, updated_at = excluded.updated_at`,
		w.ProjectID, w.Name, w.Host, w.Sealed, w.Format, w.Threshold, w.CreatedBy, w.UpdatedAt)
}

func (q queries) Webhook(ctx context.Context, projectID, name string) (store.Webhook, error) {
	return one[store.Webhook](ctx, q, `SELECT `+webhookCols+` FROM webhooks WHERE project_id = $1 AND name = $2`, projectID, name)
}

func (q queries) ListWebhooks(ctx context.Context, projectID string) ([]store.Webhook, error) {
	return many[store.Webhook](ctx, q, `SELECT `+webhookCols+` FROM webhooks WHERE project_id = $1 ORDER BY name COLLATE "C"`, projectID)
}

func (q queries) DeleteWebhook(ctx context.Context, projectID, name string) error {
	return q.exec(ctx, `DELETE FROM webhooks WHERE project_id = $1 AND name = $2`, projectID, name)
}

const deliveryCols = `id, project_id::text, webhook, body, created_at, attempts, next_at, ended_at, error`

func (q queries) AddDelivery(ctx context.Context, d store.Delivery) error {
	_, err := q.db.Exec(ctx, `INSERT INTO webhook_deliveries (id, project_id, webhook, body, created_at, next_at)
		SELECT $1, project_id, name, $4, $5, $5 FROM webhooks WHERE project_id = $2 AND name = $3 FOR KEY SHARE`,
		d.ID, d.ProjectID, d.Webhook, d.Body, d.CreatedAt)
	return translate(err)
}

func (q queries) ClaimDelivery(ctx context.Context, until, now time.Time) (store.Delivery, error) {
	return one[store.Delivery](ctx, q, `UPDATE webhook_deliveries SET attempts = attempts + 1, next_at = $1
		WHERE id = (SELECT id FROM webhook_deliveries WHERE next_at <= $2 ORDER BY next_at, seq LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING `+deliveryCols, until, now)
}

func (q queries) FinishDelivery(ctx context.Context, d store.Delivery) error {
	return q.exec(ctx, `UPDATE webhook_deliveries SET next_at = $3, ended_at = $4, error = $5 WHERE id = $1 AND attempts = $2 AND ended_at IS NULL`,
		d.ID, d.Attempts, d.NextAt, d.EndedAt, d.Error)
}

func (q queries) ListDeliveries(ctx context.Context, projectID, webhook string, limit int) ([]store.Delivery, error) {
	return many[store.Delivery](ctx, q, `SELECT `+deliveryCols+` FROM webhook_deliveries WHERE project_id = $1 AND webhook = $2 ORDER BY seq DESC LIMIT $3`,
		projectID, webhook, store.Page{Limit: limit}.Size())
}

func (q queries) DeleteOldDeliveries(ctx context.Context, before time.Time) error {
	_, err := q.db.Exec(ctx, `DELETE FROM webhook_deliveries WHERE ended_at < $1`, before)
	return translate(err)
}

func (q queries) PreviousScan(ctx context.Context, id string) (store.Scan, error) {
	return one[store.Scan](ctx, q, `SELECT `+scanCols+` FROM scans WHERE id = (
		SELECT p.id FROM scans s JOIN scans p ON p.target_id = s.target_id AND p.id <> s.id
		WHERE s.id = $1 AND p.status = 'succeeded' AND NOT p.options ? 'asOf'
			AND (coalesce(p.recheck_seq, p.seq), p.seq) < (coalesce(s.recheck_seq, s.seq), s.seq)
		ORDER BY coalesce(p.recheck_seq, p.seq) DESC, p.seq DESC LIMIT 1)`, id)
}
