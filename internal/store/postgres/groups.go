package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
)

func (q queries) WithSessions(ctx context.Context, login store.Login, now time.Time) ([]store.Known, error) {
	return many[store.Known](ctx, q, `SELECT id::text AS user_id, username, identity_subject AS subject FROM users
		WHERE login = $1 AND identity_subject IS NOT NULL AND EXISTS (SELECT 1 FROM sessions WHERE user_id = users.id AND expires_at > $2)
		ORDER BY username COLLATE "C"`, string(login), now)
}

func (q queries) EndSessions(ctx context.Context, userID string) error {
	return q.tx(ctx, func(q queries) error {
		for _, table := range []string{"sessions", "user_groups"} {
			if _, err := q.db.Exec(ctx, `DELETE FROM `+table+` WHERE user_id = $1`, userID); err != nil {
				return translate(err)
			}
		}
		return nil
	})
}

func (q queries) SetGroups(ctx context.Context, userID string, source store.Login, names []string) error {
	return q.tx(ctx, func(q queries) error {
		// The groups must not remain with who meanwhile logs in in another way.
		if err := q.exec(ctx, `SELECT 1 FROM users WHERE id = $1 AND login = $2 FOR UPDATE`, userID, string(source)); err != nil {
			return err
		}
		if _, err := q.db.Exec(ctx, `DELETE FROM user_groups WHERE user_id = $1`, userID); err != nil {
			return translate(err)
		}
		_, err := q.db.Exec(ctx, `INSERT INTO user_groups (user_id, source, name) SELECT DISTINCT $1::uuid, $2, unnest($3::text[])`, userID, string(source), names)
		return translate(err)
	})
}

func (q queries) Groups(ctx context.Context, userID string) ([]string, error) {
	rows, _ := q.db.Query(ctx, `SELECT name FROM user_groups WHERE user_id = $1 ORDER BY name COLLATE "C"`, userID)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return names, translate(err)
}

// groupUsers counts the users of the group in the row of the table g.
const groupUsers = `(SELECT count(*) FROM user_groups ug JOIN users u ON u.id = ug.user_id
	WHERE ug.source = g.source AND ug.name = g.name AND u.disabled_at IS NULL) AS users`

func (q queries) SetGroupRole(ctx context.Context, g store.Group, role authz.GlobalRole) error {
	return q.exec(ctx, `INSERT INTO group_roles (source, name, role) VALUES ($1, $2, $3)
		ON CONFLICT (source, name) DO UPDATE SET role = excluded.role`, string(g.Source), g.Name, string(role))
}

func (q queries) RemoveGroupRole(ctx context.Context, g store.Group) error {
	return q.exec(ctx, `DELETE FROM group_roles WHERE source = $1 AND name = $2`, string(g.Source), g.Name)
}

func (q queries) ListGroupRoles(ctx context.Context) ([]store.GroupRole, error) {
	return many[store.GroupRole](ctx, q, `SELECT source, name, role, `+groupUsers+` FROM group_roles g ORDER BY source, name COLLATE "C"`)
}

func (q queries) SetGroupMember(ctx context.Context, projectID string, g store.Group, role authz.ProjectRole) error {
	return q.exec(ctx, `INSERT INTO group_memberships (project_id, source, name, role) VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, source, name) DO UPDATE SET role = excluded.role`, projectID, string(g.Source), g.Name, string(role))
}

func (q queries) RemoveGroupMember(ctx context.Context, projectID string, g store.Group) error {
	return q.exec(ctx, `DELETE FROM group_memberships WHERE project_id = $1 AND source = $2 AND name = $3`, projectID, string(g.Source), g.Name)
}

func (q queries) ListGroupMembers(ctx context.Context, projectID string) ([]store.GroupMember, error) {
	return many[store.GroupMember](ctx, q, `SELECT source, name, role, `+groupUsers+` FROM group_memberships g WHERE project_id = $1
		ORDER BY source, name COLLATE "C"`, projectID)
}

func (q queries) Roles(ctx context.Context, userID string) (store.Roles, error) {
	rows, _ := q.db.Query(ctx, `SELECT project_id::text, role FROM memberships WHERE user_id = $1
		UNION ALL SELECT project_id::text, role FROM group_memberships JOIN user_groups USING (source, name) WHERE user_id = $1
		UNION SELECT '', role FROM group_roles JOIN user_groups USING (source, name) WHERE user_id = $1
		ORDER BY 1, 2`, userID)
	out := store.Roles{Projects: map[string]authz.ProjectRole{}}
	var project, role string
	_, err := pgx.ForEachRow(rows, []any{&project, &role}, func() error {
		if project == "" {
			out.ByGroup = append(out.ByGroup, authz.GlobalRole(role))
		} else {
			out.Projects[project] = out.Projects[project].Highest(authz.ProjectRole(role))
		}
		return nil
	})
	if err != nil {
		return store.Roles{}, translate(err)
	}
	return out, nil
}
