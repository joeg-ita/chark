// Package postgres implements store.Store on PostgreSQL.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
)

// Keys of the advisory locks.
const (
	lockMigrations = 0x636861726b01 // "chark" 1
	lockAdmins     = 0x636861726b02
	lockQueue      = 0x636861726b03
	lockClaims     = 0x636861726b04
	lockVulns      = 0x63680001 // with the name of the feed
)

// db is satisfied by the pool and by a transaction (where Begin is a savepoint).
type db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, src pgx.CopyFromSource) (int64, error)
}

// Store is a store.Store on PostgreSQL.
type Store struct {
	queries
	pool *pgxpool.Pool
}

// queries implements store.Store over the pool or a transaction.
type queries struct{ db db }

var _ store.Store = (*Store)(nil)

// Open connects to the database and checks that it answers. It does not migrate the schema.
func Open(ctx context.Context, url string, maxConns int32) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database URL: %w", err) // pgx hides the password
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connecting to the database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connecting to the database: %w", err)
	}
	return &Store{queries: queries{pool}, pool: pool}, nil
}

// Close releases the connections.
func (s *Store) Close() { s.pool.Close() }

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (q queries) tx(ctx context.Context, fn func(queries) error) error {
	return pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error { return fn(queries{tx}) })
}

func (q queries) Tx(ctx context.Context, fn func(store.Store) error) error {
	return q.tx(ctx, func(t queries) error { return fn(t) })
}

// translate maps the errors of PostgreSQL to those of package store.
func translate(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return err
	}
	switch pe.Code {
	case "23505": // unique_violation
		return fmt.Errorf("%w (%s)", store.ErrConflict, pe.ConstraintName)
	case "23503": // foreign_key_violation
		return fmt.Errorf("%w (%s)", store.ErrNotFound, pe.ConstraintName)
	case "23514", "23502": // check_violation, not_null_violation
		return fmt.Errorf("%w (%s)", store.ErrInvalid, pe.ConstraintName)
	case "22P02": // invalid_text_representation: an ID that is not a UUID
		return store.ErrNotFound
	}
	return err
}

func one[T any](ctx context.Context, q queries, sql string, args ...any) (T, error) {
	rows, _ := q.db.Query(ctx, sql, args...) // the error is returned by the collector
	v, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[T])
	return v, translate(err)
}

func many[T any](ctx context.Context, q queries, sql string, args ...any) ([]T, error) {
	rows, _ := q.db.Query(ctx, sql, args...)
	v, err := pgx.CollectRows(rows, pgx.RowToStructByName[T])
	return v, translate(err)
}

// exec runs a statement that must change at least one row.
func (q queries) exec(ctx context.Context, sql string, args ...any) error {
	tag, err := q.db.Exec(ctx, sql, args...)
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

const userCols = `id::text, username, login, password_hash, coalesce(global_role, '') AS global_role, created_at, disabled_at`

func (q queries) CreateUser(ctx context.Context, u store.User) (store.User, error) {
	if u.Login == "" {
		u.Login = store.LoginPassword
	}
	return one[store.User](ctx, q, `INSERT INTO users (username, login, password_hash, global_role, created_at)
		VALUES ($1, $2, $3, nullif($4, ''), $5) RETURNING `+userCols, u.Username, string(u.Login), u.PasswordHash, string(u.GlobalRole), u.CreatedAt)
}

func (q queries) User(ctx context.Context, id string) (store.User, error) {
	return one[store.User](ctx, q, `SELECT `+userCols+` FROM users WHERE id = $1`, id)
}

func (q queries) UserByName(ctx context.Context, username string) (store.User, error) {
	return one[store.User](ctx, q, `SELECT `+userCols+` FROM users WHERE username = $1`, username)
}

func (q queries) ListUsers(ctx context.Context, page store.Page) ([]store.User, error) {
	return many[store.User](ctx, q, `SELECT `+userCols+` FROM users WHERE username COLLATE "C" > $1
		ORDER BY username COLLATE "C" LIMIT $2`, page.After, page.Size())
}

func (q queries) UpdateUser(ctx context.Context, id string, up store.UserUpdate, now time.Time) (store.User, error) {
	var out store.User
	err := q.tx(ctx, func(q queries) error {
		// Serializes the changes, so that two administrators cannot remove each other.
		if _, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(lockAdmins)); err != nil {
			return err
		}
		u, err := one[store.User](ctx, q, `SELECT `+userCols+` FROM users WHERE id = $1 FOR UPDATE`, id)
		if err != nil {
			return err
		}
		if up.OnlyWithoutRole {
			var byGroup bool
			if err := q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_groups JOIN group_roles USING (source, name) WHERE user_id = $1)`, id).Scan(&byGroup); err != nil {
				return err
			}
			if byGroup || u.GlobalRole != "" {
				return store.ErrProtected
			}
		}
		wasAdmin := u.GlobalRole == authz.SystemAdmin && u.DisabledAt == nil
		if up.GlobalRole != nil {
			u.GlobalRole = *up.GlobalRole
		}
		newLogin := up.PasswordHash != nil || up.Login != ""
		if up.PasswordHash != nil {
			u.Login, u.PasswordHash = store.LoginPassword, *up.PasswordHash
		} else if up.Login != "" {
			u.Login, u.PasswordHash = up.Login, ""
		}
		if up.Disabled != nil {
			switch {
			case !*up.Disabled:
				u.DisabledAt = nil
			case u.DisabledAt == nil:
				u.DisabledAt = &now
			}
		}
		if wasAdmin && (u.GlobalRole != authz.SystemAdmin || u.DisabledAt != nil) {
			var others int
			if err := q.db.QueryRow(ctx, `SELECT count(*) FROM users
				WHERE global_role = 'system-admin' AND disabled_at IS NULL AND id <> $1`, id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return store.ErrLastAdmin
			}
		}
		if out, err = one[store.User](ctx, q, `UPDATE users SET password_hash = $2, global_role = nullif($3, ''), disabled_at = $4, login = $6,
				identity_issuer = CASE WHEN $5 THEN NULL ELSE identity_issuer END, identity_subject = CASE WHEN $5 THEN NULL ELSE identity_subject END
			WHERE id = $1 RETURNING `+userCols, id, u.PasswordHash, string(u.GlobalRole), u.DisabledAt, newLogin, string(u.Login)); err != nil {
			return err
		}
		if newLogin || u.DisabledAt != nil {
			return q.EndSessions(ctx, id)
		}
		return nil
	})
	if err != nil {
		return store.User{}, err
	}
	return out, nil
}

func (q queries) IdentityUser(ctx context.Context, id store.Identity, username string, create bool, now time.Time) (store.User, bool, error) {
	known := func() (store.User, error) {
		return one[store.User](ctx, q, `SELECT `+userCols+` FROM users
			WHERE login = $1 AND identity_issuer = $2 AND identity_subject = $3 AND disabled_at IS NULL FOR UPDATE`, string(id.Login), id.Issuer, id.Subject)
	}
	u, err := known()
	if username == "" || !errors.Is(err, store.ErrNotFound) {
		return u, false, err
	}
	// NOT EXISTS: the identity may belong to a disabled user.
	u, err = one[store.User](ctx, q, `UPDATE users SET identity_issuer = $2, identity_subject = $3
		WHERE username = $4 AND login = $1 AND identity_subject IS NULL AND disabled_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM users WHERE identity_issuer = $2 AND identity_subject = $3)
		RETURNING `+userCols, string(id.Login), id.Issuer, id.Subject, username)
	if create && errors.Is(err, store.ErrNotFound) {
		u, err = one[store.User](ctx, q, `INSERT INTO users (username, login, password_hash, identity_issuer, identity_subject, created_at)
			VALUES ($1, $2, '', $3, $4, $5) ON CONFLICT DO NOTHING RETURNING `+userCols, username, string(id.Login), id.Issuer, id.Subject, now)
		if err == nil {
			return u, true, nil
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		u, err = known() // another login of the same person may have been faster
	}
	return u, false, err
}

const projectCols = `id::text, slug, name, settings, created_at, archived_at`

func (q queries) CreateProject(ctx context.Context, p store.Project) (store.Project, error) {
	if p.Settings == nil {
		p.Settings = []byte("{}")
	}
	return one[store.Project](ctx, q, `INSERT INTO projects (slug, name, settings, created_at)
		VALUES ($1, $2, $3, $4) RETURNING `+projectCols, p.Slug, p.Name, p.Settings, p.CreatedAt)
}

func (q queries) Project(ctx context.Context, id string) (store.Project, error) {
	return one[store.Project](ctx, q, `SELECT `+projectCols+` FROM projects WHERE id = $1`, id)
}

func (q queries) ProjectBySlug(ctx context.Context, slug string) (store.Project, error) {
	return one[store.Project](ctx, q, `SELECT `+projectCols+` FROM projects WHERE slug = $1`, slug)
}

func (q queries) ListProjects(ctx context.Context, all bool, ids []string, page store.Page) ([]store.Project, error) {
	return many[store.Project](ctx, q, `SELECT `+projectCols+` FROM projects WHERE slug COLLATE "C" > $1
		AND ($2 OR id::text = ANY($3)) ORDER BY slug COLLATE "C" LIMIT $4`, page.After, all, ids, page.Size())
}

func (q queries) UpdateProject(ctx context.Context, id string, up store.ProjectUpdate, now time.Time) (store.Project, error) {
	return one[store.Project](ctx, q, `UPDATE projects SET
			name = coalesce($2, name),
			settings = coalesce($3, settings),
			archived_at = CASE WHEN $4::boolean IS NULL THEN archived_at
				WHEN $4 THEN coalesce(archived_at, $5) END
		WHERE id = $1 RETURNING `+projectCols, id, up.Name, up.Settings, up.Archived, now)
}

func (q queries) DeleteProject(ctx context.Context, id string) error {
	return q.exec(ctx, `DELETE FROM projects WHERE id = $1`, id)
}

func (q queries) SetMember(ctx context.Context, projectID, userID string, role authz.ProjectRole) error {
	return q.exec(ctx, `INSERT INTO memberships (project_id, user_id, role) VALUES ($1, $2, $3)
		ON CONFLICT (project_id, user_id) DO UPDATE SET role = excluded.role`, projectID, userID, string(role))
}

func (q queries) RemoveMember(ctx context.Context, projectID, userID string) error {
	return q.exec(ctx, `DELETE FROM memberships WHERE project_id = $1 AND user_id = $2`, projectID, userID)
}

func (q queries) ListMembers(ctx context.Context, projectID string) ([]store.Member, error) {
	return many[store.Member](ctx, q, `SELECT u.id::text AS user_id, u.username, m.role
		FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.project_id = $1
		ORDER BY u.username COLLATE "C"`, projectID)
}

const keyCols = `id, project_id::text, name, role, secret_hash, coalesce(created_by::text, '') AS created_by,
	coalesce((SELECT username FROM users WHERE users.id = created_by), '') AS created_by_name,
	created_at, expires_at, revoked_at, last_used_at`

func (q queries) CreateAPIKey(ctx context.Context, k store.APIKey) error {
	return q.exec(ctx, `INSERT INTO api_keys (id, project_id, name, role, secret_hash, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, nullif($6, '')::uuid, $7, $8)`,
		k.ID, k.ProjectID, k.Name, string(k.Role), k.SecretHash, k.CreatedBy, k.CreatedAt, k.ExpiresAt)
}

func (q queries) APIKey(ctx context.Context, id string) (store.APIKey, error) {
	return one[store.APIKey](ctx, q, `SELECT `+keyCols+` FROM api_keys WHERE id = $1`, id)
}

func (q queries) ListAPIKeys(ctx context.Context, projectID string) ([]store.APIKey, error) {
	return many[store.APIKey](ctx, q, `SELECT `+keyCols+` FROM api_keys WHERE project_id = $1 ORDER BY created_at, id`, projectID)
}

func (q queries) RevokeAPIKey(ctx context.Context, projectID, id string, now time.Time) error {
	return q.exec(ctx, `UPDATE api_keys SET revoked_at = coalesce(revoked_at, $3) WHERE project_id = $1 AND id = $2`,
		projectID, id, now)
}

func (q queries) RotateAPIKey(ctx context.Context, projectID, id string, next store.APIKey, oldUntil, now time.Time) (store.APIKey, error) {
	err := q.tx(ctx, func(q queries) error {
		old, err := one[store.APIKey](ctx, q, `SELECT `+keyCols+` FROM api_keys WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, id)
		if err != nil {
			return err
		}
		if !old.Active(now) {
			return store.ErrInactive
		}
		next.ProjectID, next.Name, next.Role = old.ProjectID, old.Name, old.Role
		if err := q.CreateAPIKey(ctx, next); err != nil {
			return err
		}
		if !oldUntil.After(now) {
			return q.RevokeAPIKey(ctx, projectID, id, now)
		}
		return q.exec(ctx, `UPDATE api_keys SET expires_at = least(expires_at, $2) WHERE id = $1`, id, oldUntil)
	})
	if err != nil {
		return store.APIKey{}, err
	}
	return next, nil
}

func (q queries) TouchAPIKey(ctx context.Context, id string, now time.Time) error {
	_, err := q.db.Exec(ctx, `UPDATE api_keys SET last_used_at = $2
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $3)`, id, now, now.Add(-time.Minute))
	return err
}

func (q queries) CreateSession(ctx context.Context, s store.Session, u store.User) error {
	// FOR SHARE waits for a concurrent change of the user, then checks the new values.
	return q.exec(ctx, `INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
		SELECT $1, id, $3, $4 FROM users
		WHERE id = $2 AND password_hash = $5 AND login = $6 AND disabled_at IS NULL FOR SHARE`,
		s.TokenHash, u.ID, s.CreatedAt, s.ExpiresAt, u.PasswordHash, string(u.Login))
}

func (q queries) SessionUser(ctx context.Context, tokenHash []byte, now time.Time) (store.User, error) {
	return one[store.User](ctx, q, `SELECT `+userCols+` FROM users WHERE disabled_at IS NULL
		AND id = (SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > $2)`, tokenHash, now)
}

func (q queries) DeleteSession(ctx context.Context, tokenHash []byte) error {
	return q.exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
}

func (q queries) CountLogin(ctx context.Context, key string, window time.Duration, now time.Time) (int, error) {
	var n int
	err := q.db.QueryRow(ctx, `INSERT INTO login_attempts AS a (key, count, window_start) VALUES ($1, 1, $2)
		ON CONFLICT (key) DO UPDATE SET
			count = CASE WHEN a.window_start <= $3 THEN 1 ELSE a.count + 1 END,
			window_start = CASE WHEN a.window_start <= $3 THEN $2 ELSE a.window_start END
		RETURNING count`, key, now, now.Add(-window)).Scan(&n)
	return n, err
}

func (q queries) LoginSucceeded(ctx context.Context, userKey, addrKey string) error {
	return q.tx(ctx, func(q queries) error {
		if _, err := q.db.Exec(ctx, `DELETE FROM login_attempts WHERE key = $1`, userKey); err != nil {
			return err
		}
		_, err := q.db.Exec(ctx, `UPDATE login_attempts SET count = greatest(count - 1, 0) WHERE key = $1`, addrKey)
		return err
	})
}

func (q queries) Cleanup(ctx context.Context, window time.Duration, now time.Time) error {
	return q.tx(ctx, func(q queries) error {
		if _, err := q.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now); err != nil {
			return err
		}
		_, err := q.db.Exec(ctx, `DELETE FROM login_attempts WHERE window_start <= $1`, now.Add(-window))
		return err
	})
}

func (q queries) AppendAudit(ctx context.Context, e store.AuditEvent) error {
	if e.Details == nil {
		e.Details = map[string]string{}
	}
	return q.exec(ctx, `INSERT INTO audit_events (at, actor_kind, actor_id, actor_name, action,
			object_type, object_id, project_id, outcome, remote_addr, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		e.At, e.ActorKind, e.ActorID, e.ActorName, e.Action, e.ObjectType, e.ObjectID, e.ProjectID, e.Outcome, e.RemoteAddr, e.Details)
}

func (q queries) ListAudit(ctx context.Context, projectID string, before int64, limit int) ([]store.AuditEvent, error) {
	return many[store.AuditEvent](ctx, q, `SELECT * FROM audit_events
		WHERE ($1 = '' OR project_id = $1) AND ($2::bigint <= 0 OR id < $2) ORDER BY id DESC LIMIT $3`,
		projectID, before, store.Page{Limit: limit}.Size())
}
