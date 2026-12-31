package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/joeg-ita/chark/internal/store"
)

const credentialCols = `project_id::text, host, username, token, coalesce(created_by::text, '') AS created_by,
	coalesce((SELECT username FROM users WHERE users.id = created_by), '') AS created_by_name, updated_at`

func (q queries) SetGitCredential(ctx context.Context, c store.GitCredential) error {
	return q.exec(ctx, `INSERT INTO git_credentials (project_id, host, username, token, created_by, updated_at)
		VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, $6)
		ON CONFLICT (project_id, host) DO UPDATE SET username = excluded.username, token = excluded.token,
			created_by = excluded.created_by, updated_at = excluded.updated_at`,
		c.ProjectID, c.Host, c.Username, c.Token, c.CreatedBy, c.UpdatedAt)
}

func (q queries) GitCredential(ctx context.Context, projectID, host string) (store.GitCredential, error) {
	return one[store.GitCredential](ctx, q, `SELECT `+credentialCols+` FROM git_credentials WHERE project_id = $1 AND host = $2`, projectID, host)
}

func (q queries) ListGitCredentials(ctx context.Context, projectID string) ([]store.GitCredential, error) {
	return many[store.GitCredential](ctx, q, `SELECT `+credentialCols+` FROM git_credentials WHERE project_id = $1 ORDER BY host COLLATE "C"`, projectID)
}

func (q queries) DeleteGitCredential(ctx context.Context, projectID, host string) error {
	return q.exec(ctx, `DELETE FROM git_credentials WHERE project_id = $1 AND host = $2`, projectID, host)
}

const vexCols = `project_id::text, name, data, statements, coalesce(created_by::text, '') AS created_by,
	coalesce((SELECT username FROM users WHERE users.id = created_by), '') AS created_by_name, updated_at`

func (q queries) SetVEX(ctx context.Context, d store.VEXDocument) error {
	return q.exec(ctx, `INSERT INTO vex_documents (project_id, name, data, statements, created_by, updated_at)
		VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, $6)
		ON CONFLICT (project_id, name) DO UPDATE SET data = excluded.data, statements = excluded.statements,
			created_by = excluded.created_by, updated_at = excluded.updated_at`,
		d.ProjectID, d.Name, d.Data, d.Statements, d.CreatedBy, d.UpdatedAt)
}

func (q queries) VEX(ctx context.Context, projectID, name string) (store.VEXDocument, error) {
	return one[store.VEXDocument](ctx, q, `SELECT `+vexCols+` FROM vex_documents WHERE project_id = $1 AND name = $2`, projectID, name)
}

func (q queries) ListVEX(ctx context.Context, projectID string) ([]store.VEXDocument, error) {
	return many[store.VEXDocument](ctx, q, `SELECT `+vexCols+` FROM vex_documents WHERE project_id = $1 ORDER BY name COLLATE "C"`, projectID)
}

func (q queries) DeleteVEX(ctx context.Context, projectID, name string) error {
	return q.exec(ctx, `DELETE FROM vex_documents WHERE project_id = $1 AND name = $2`, projectID, name)
}

const contextCols = `project_id::text, name, data, coalesce(created_by::text, '') AS created_by,
	coalesce((SELECT username FROM users WHERE users.id = created_by), '') AS created_by_name, updated_at`

func (q queries) SetCryptoContext(ctx context.Context, c store.CryptoContext) error {
	return q.exec(ctx, `INSERT INTO crypto_contexts (project_id, name, data, created_by, updated_at) VALUES ($1, $2, $3, nullif($4, '')::uuid, $5)
		ON CONFLICT (project_id, name) DO UPDATE SET data = excluded.data, created_by = excluded.created_by, updated_at = excluded.updated_at`,
		c.ProjectID, c.Name, c.Data, c.CreatedBy, c.UpdatedAt)
}

func (q queries) CryptoContext(ctx context.Context, projectID, name string) (store.CryptoContext, error) {
	return one[store.CryptoContext](ctx, q, `SELECT `+contextCols+` FROM crypto_contexts WHERE project_id = $1 AND name = $2`, projectID, name)
}

func (q queries) ListCryptoContexts(ctx context.Context, projectID string) ([]store.CryptoContext, error) {
	return many[store.CryptoContext](ctx, q, `SELECT `+contextCols+` FROM crypto_contexts WHERE project_id = $1 ORDER BY name COLLATE "C"`, projectID)
}

func (q queries) DeleteCryptoContext(ctx context.Context, projectID, name string) error {
	return q.exec(ctx, `DELETE FROM crypto_contexts WHERE project_id = $1 AND name = $2`, projectID, name)
}

const scanCols = `id::text, seq, project_id::text, created_by_kind, created_by_id, created_by_name, created_at, target_id::text,
	(SELECT slug FROM targets WHERE targets.id = scans.target_id) AS target, name, kind,
	upload, sha256, size, git_url, git_ref, git_commit, image_ref, image_digest, options, status, error, started_at, finished_at, attempts, lease,
	lease_until, cancel_requested, vulnerabilities, checked_at, recheck_of`

func (q queries) CreateScan(ctx context.Context, s store.Scan, quota store.Quota) (store.Scan, error) {
	if s.Options == nil {
		s.Options = []byte("{}")
	}
	var out store.Scan
	err := q.tx(ctx, func(q queries) error {
		// Serializes the insertions, so that the limit is exact.
		if _, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(lockQueue)); err != nil {
			return err
		}
		if err := q.CheckQuota(ctx, s.ProjectID, s.Size, quota); err != nil {
			return err
		}
		var err error
		out, err = one[store.Scan](ctx, q, `INSERT INTO scans (project_id, created_by_kind, created_by_id, created_by_name, created_at,
				target_id, name, kind, upload, sha256, size, git_url, git_ref, options, image_ref)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING `+scanCols,
			s.ProjectID, string(s.CreatedByKind), s.CreatedByID, s.CreatedByName, s.CreatedAt,
			s.TargetID, s.Name, s.Kind, s.Upload, s.SHA256, s.Size, s.GitURL, s.GitRef, s.Options, s.ImageRef)
		return err
	})
	return out, err
}

func (q queries) CheckQuota(ctx context.Context, projectID string, size int64, quota store.Quota) error {
	var all, own int
	var bytes int64
	if err := q.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'queued'), count(*) FILTER (WHERE status = 'queued' AND project_id = $1),
			coalesce(sum(size) FILTER (WHERE project_id = $1), 0)::bigint
		FROM scans WHERE status IN ('queued', 'running')`, projectID).Scan(&all, &own, &bytes); err != nil {
		return translate(err)
	}
	switch {
	case quota.Queue > 0 && all >= quota.Queue:
		return store.ErrQueueFull
	case quota.ProjectQueue > 0 && own >= quota.ProjectQueue, quota.ProjectBytes > 0 && bytes > 0 && bytes+size > quota.ProjectBytes:
		return store.ErrProjectQueue // alone, an upload has only the limit of the uploads
	}
	return nil
}

func (q queries) CountQueued(ctx context.Context) (n int, err error) {
	err = q.db.QueryRow(ctx, `SELECT count(*) FROM scans WHERE status = 'queued'`).Scan(&n)
	return n, err
}

func (q queries) Scan(ctx context.Context, projectID, id string) (store.Scan, error) {
	return one[store.Scan](ctx, q, `SELECT `+scanCols+` FROM scans WHERE project_id = $1 AND id = $2`, projectID, id)
}

func (q queries) ListScans(ctx context.Context, projectID, targetID string, before int64, limit int) ([]store.Scan, error) {
	return many[store.Scan](ctx, q, `SELECT `+scanCols+` FROM scans WHERE project_id = $1 AND ($2::bigint <= 0 OR seq < $2)
		AND ($4 = '' OR target_id = nullif($4, '')::uuid) ORDER BY seq DESC LIMIT $3`, projectID, before, store.Page{Limit: limit}.Size(), targetID)
}

func (q queries) ScanResult(ctx context.Context, id string) (data []byte, err error) {
	err = q.db.QueryRow(ctx, `SELECT data FROM scan_results WHERE scan_id = $1`, id).Scan(&data)
	return data, translate(err)
}

func (q queries) CancelScan(ctx context.Context, projectID, id string, now time.Time) (store.Scan, error) {
	s, err := one[store.Scan](ctx, q, `UPDATE scans SET cancel_requested = true,
			status = CASE status WHEN 'queued' THEN 'canceled' ELSE status END,
			finished_at = CASE status WHEN 'queued' THEN $3::timestamptz END
		WHERE project_id = $1 AND id = $2 AND status IN ('queued', 'running') RETURNING `+scanCols, projectID, id, now)
	if errors.Is(err, store.ErrNotFound) {
		if _, err := q.Scan(ctx, projectID, id); err != nil {
			return s, err
		}
		return s, store.ErrFinished
	}
	return s, err
}

func (q queries) DeleteScan(ctx context.Context, projectID, id string) error {
	err := q.exec(ctx, `DELETE FROM scans WHERE project_id = $1 AND id = $2 AND status NOT IN ('queued', 'running')`, projectID, id)
	if errors.Is(err, store.ErrNotFound) {
		if _, err := q.Scan(ctx, projectID, id); err != nil {
			return err
		}
		return store.ErrActive
	}
	return err
}

func (q queries) DeleteOldScans(ctx context.Context, now time.Time) (map[string]int, error) {
	// Hours, because the length of a day depends on the time zone.
	rows, err := q.db.Query(ctx, `WITH gone AS (
		DELETE FROM scans WHERE id IN (
			SELECT s.id FROM projects p JOIN scans s ON s.project_id = p.id
			WHERE p.archived_at IS NULL AND (p.settings->>'retentionDays')::int > 0
			AND s.finished_at < $1::timestamptz - make_interval(hours => 24 * (p.settings->>'retentionDays')::int)
			LIMIT 1000)
		RETURNING project_id)
		SELECT project_id::text, count(*) FROM gone GROUP BY project_id`, now)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	var id string
	var n int
	_, err = pgx.ForEachRow(rows, []any{&id, &n}, func() error { out[id] = n; return nil })
	return out, err
}

func (q queries) ClaimScan(ctx context.Context, lease string, until, now time.Time, maxRunning int) (out store.Scan, err error) {
	err = q.tx(ctx, func(q queries) error {
		// One at a time, so that each one sees what the others have taken.
		if _, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(lockClaims)); err != nil {
			return err
		}
		out, err = one[store.Scan](ctx, q, `WITH projects AS (
				SELECT project_id, count(*) FILTER (WHERE status = 'running') AS running FROM scans WHERE status IN ('queued', 'running') GROUP BY 1
			), turns AS (
				SELECT project_id, running, (SELECT started_at FROM scans l WHERE l.project_id = p.project_id AND started_at IS NOT NULL
					AND recheck_of = '' ORDER BY seq DESC LIMIT 1) AS last FROM projects p
			)
			UPDATE scans SET status = 'running', lease = $1, lease_until = $2, started_at = $3, attempts = attempts + 1
			WHERE id = (SELECT id FROM scans JOIN turns USING (project_id) WHERE status = 'queued' AND ($4 = 0 OR running < $4)
				ORDER BY running, last NULLS FIRST, seq LIMIT 1 FOR UPDATE OF scans SKIP LOCKED) RETURNING `+scanCols,
			lease, until, now, maxRunning)
		return err
	})
	return out, err
}

// held selects the scan of a worker; an empty lease must not match those nobody holds.
const held = ` WHERE lease = $1 AND $1 <> ''`

func (q queries) RenewScan(ctx context.Context, lease string, until time.Time) (cancel bool, err error) {
	err = q.db.QueryRow(ctx, `UPDATE scans SET lease_until = $2`+held+` RETURNING cancel_requested`, lease, until).Scan(&cancel)
	return cancel, translate(err)
}

func (q queries) FinishScan(ctx context.Context, lease string, o store.ScanOutcome, now time.Time) error {
	return q.tx(ctx, func(q queries) error {
		var id string
		if err := q.db.QueryRow(ctx, `UPDATE scans SET status = $2, error = $3, git_commit = $4, finished_at = $5, vulnerabilities = $6, vuln_version = $7, image_digest = $8,
			checked_at = CASE WHEN $6::jsonb IS NOT NULL THEN $5::timestamptz END, lease = '', lease_until = NULL`+
			held+` RETURNING id::text`, lease, string(o.Status), o.Error, o.GitCommit, now, o.Vulnerabilities, o.VulnVersion, o.ImageDigest).Scan(&id); err != nil {
			return translate(err)
		}
		if o.Status != store.Succeeded {
			return nil
		}
		for _, d := range o.Deliveries {
			if err := q.AddDelivery(ctx, d); err != nil {
				return err
			}
		}
		return q.exec(ctx, `INSERT INTO scan_results (scan_id, data) VALUES ($1, $2)`, id, o.Result)
	})
}

// requeue is the SET clause for a scan that lost its worker. $2 is the current time.
const requeue = ` SET lease = '', lease_until = NULL,
	status = CASE WHEN cancel_requested THEN 'canceled' ELSE 'queued' END,
	started_at = CASE WHEN cancel_requested THEN started_at END,
	finished_at = CASE WHEN cancel_requested THEN $2::timestamptz END`

func (q queries) ReleaseScan(ctx context.Context, lease string, now time.Time) error {
	return q.exec(ctx, `UPDATE scans`+requeue+`, attempts = attempts - 1`+held, lease, now)
}

func (q queries) ExpireScans(ctx context.Context, now time.Time) (n int, err error) {
	err = q.tx(ctx, func(q queries) error {
		const expired = ` WHERE status = 'running' AND lease_until < $2`
		tag, err := q.db.Exec(ctx, `UPDATE scans SET lease = '', lease_until = NULL, status = 'failed', finished_at = $2, error = $1`+
			expired+` AND attempts > 1 AND NOT cancel_requested`, "the server stopped twice during the scan", now)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		tag, err = q.db.Exec(ctx, `UPDATE scans`+requeue+expired+` AND $1 = ''`, "", now)
		n += int(tag.RowsAffected())
		return err
	})
	return n, err
}

func (q queries) VulnVersion(ctx context.Context) (version int64, age time.Duration, err error) {
	var seconds float64
	// The clock of the database: it is the one that dates the loads.
	err = q.db.QueryRow(ctx, `SELECT count(*), coalesce(extract(epoch FROM clock_timestamp() - max(at)), 0)::float8 FROM vuln_loads`).Scan(&version, &seconds)
	return version, time.Duration(seconds * float64(time.Second)), err
}

// newest sorts the scans by the age of what they read, not by when they were made.
const newest = ` ORDER BY coalesce(recheck_seq, seq) DESC, seq DESC LIMIT 1`

func (q queries) ClaimRecheck(ctx context.Context, version int64) (store.Scan, error) {
	return one[store.Scan](ctx, q, `SELECT `+scanCols+` FROM scans WHERE id = (
		SELECT s.id FROM projects p JOIN targets t ON t.project_id = p.id
			JOIN LATERAL (SELECT id FROM scans WHERE target_id = t.id AND status = 'succeeded' AND NOT options ? 'asOf'`+newest+`) cur ON true
			JOIN scans s ON s.id = cur.id
		WHERE p.archived_at IS NULL AND s.vuln_version < $1 LIMIT 1 FOR UPDATE OF s SKIP LOCKED)`, version)
}

func (q queries) FinishRecheck(ctx context.Context, id string, version int64, now time.Time, o *store.ScanOutcome, by string) (out store.Scan, err error) {
	err = q.tx(ctx, func(q queries) error {
		if err := q.exec(ctx, `UPDATE scans SET vuln_version = $2, checked_at = $3 WHERE id = $1`, id, version, now); err != nil || o == nil {
			return err
		}
		out, err = one[store.Scan](ctx, q, `INSERT INTO scans (project_id, created_by_kind, created_by_id, created_by_name, created_at, target_id, name, kind,
				upload, sha256, size, git_url, git_ref, git_commit, image_ref, image_digest, options, status, started_at, finished_at, vulnerabilities, vuln_version, checked_at, recheck_of, recheck_seq)
			SELECT project_id, 'system', '', $4, $3, target_id, name, kind, upload, sha256, size, git_url, git_ref, git_commit, image_ref, image_digest, options, 'succeeded',
				$3, $3, $5, $2, $3, id::text, coalesce(recheck_seq, seq) FROM scans WHERE id = $1 RETURNING `+scanCols, id, version, now, by, o.Vulnerabilities)
		if err != nil {
			return err
		}
		return q.exec(ctx, `INSERT INTO scan_results (scan_id, data) VALUES ($1, $2)`, out.ID, o.Result)
	})
	return out, err
}

func (q queries) ActiveScans(ctx context.Context) ([]store.Scan, error) {
	return many[store.Scan](ctx, q, `SELECT `+scanCols+` FROM scans WHERE status IN ('queued', 'running') ORDER BY seq`)
}
