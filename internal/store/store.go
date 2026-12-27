// Package store defines the persistent data of the server and the interface to it.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
)

// Errors returned by a Store, to test with errors.Is.
var (
	ErrNotFound = errors.New("not found")
	// ErrConflict: a unique value is already taken.
	ErrConflict = errors.New("already exists")
	// ErrInvalid: a value violates a constraint.
	ErrInvalid = errors.New("invalid value")
	// ErrLastAdmin: the change would leave the server without an active system-admin.
	ErrLastAdmin = errors.New("the last active system-admin cannot be removed")
	// ErrProtected: the user has a global role and the change was only for users without.
	ErrProtected = errors.New("the user has a global role")
	// ErrInactive: the API key is revoked or expired.
	ErrInactive = errors.New("the API key is revoked or expired")
)

// User is a person.
type User struct {
	ID           string           `db:"id"`
	Username     string           `db:"username"`
	PasswordHash string           `db:"password_hash"`
	GlobalRole   authz.GlobalRole `db:"global_role"`
	CreatedAt    time.Time        `db:"created_at"`
	DisabledAt   *time.Time       `db:"disabled_at"`
}

// UserUpdate holds the changes to a user; nil fields are left alone.
type UserUpdate struct {
	Disabled     *bool
	PasswordHash *string
	GlobalRole   *authz.GlobalRole // "" removes the role
	// OnlyWithoutRole makes the update fail with ErrProtected if the user has a global
	// role. It is checked in the same transaction, for callers that are not system-admin.
	OnlyWithoutRole bool
}

// Project groups scans, members and credentials.
type Project struct {
	ID         string          `db:"id"`
	Slug       string          `db:"slug"`
	Name       string          `db:"name"`
	Settings   json.RawMessage `db:"settings"`
	CreatedAt  time.Time       `db:"created_at"`
	ArchivedAt *time.Time      `db:"archived_at"`
}

// Authz returns the view of the project used by authz.Can.
func (p Project) Authz() *authz.Project {
	return &authz.Project{ID: p.ID, Archived: p.ArchivedAt != nil}
}

// ProjectUpdate holds the changes to a project; nil fields are left alone.
type ProjectUpdate struct {
	Name     *string
	Settings json.RawMessage
	Archived *bool
}

// Member is a user with a role on a project.
type Member struct {
	UserID   string            `db:"user_id"`
	Username string            `db:"username"`
	Role     authz.ProjectRole `db:"role"`
}

// APIKey is a credential of a project. The secret itself is never stored.
type APIKey struct {
	ID         string            `db:"id"`
	ProjectID  string            `db:"project_id"`
	Name       string            `db:"name"`
	Role       authz.ProjectRole `db:"role"`
	SecretHash []byte            `db:"secret_hash"`
	CreatedBy  string            `db:"created_by"` // user ID, "" if the user no longer exists
	// CreatedByName is the username of CreatedBy, filled when reading.
	CreatedByName string     `db:"created_by_name"`
	CreatedAt     time.Time  `db:"created_at"`
	ExpiresAt     time.Time  `db:"expires_at"`
	RevokedAt     *time.Time `db:"revoked_at"`
	LastUsedAt    *time.Time `db:"last_used_at"`
}

// Active reports whether the key can be used at the given time.
func (k APIKey) Active(now time.Time) bool { return k.RevokedAt == nil && now.Before(k.ExpiresAt) }

// Session is a logged-in user, identified by the hash of its token.
type Session struct {
	TokenHash []byte
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Outcomes of an audit event.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

// AuditEvent records who did what. Details must never contain secrets.
type AuditEvent struct {
	ID         int64             `db:"id"`
	At         time.Time         `db:"at"`
	ActorKind  string            `db:"actor_kind"`
	ActorID    string            `db:"actor_id"`
	ActorName  string            `db:"actor_name"`
	Action     string            `db:"action"`
	ObjectType string            `db:"object_type"`
	ObjectID   string            `db:"object_id"`
	ProjectID  string            `db:"project_id"`
	Outcome    string            `db:"outcome"`
	RemoteAddr string            `db:"remote_addr"`
	Details    map[string]string `db:"details"`
}

// Page selects a part of a list: the items after the given key, at most Limit.
type Page struct {
	After string
	Limit int
}

// MaxPage is the largest page; it is also used when Limit is not between 1 and MaxPage.
const MaxPage = 200

// Size returns the limit to apply.
func (p Page) Size() int {
	if p.Limit < 1 || p.Limit > MaxPage {
		return MaxPage
	}
	return p.Limit
}

// Store is the persistent state of the server. Times are always given by the caller.
type Store interface {
	// Tx runs fn in a transaction: if fn returns an error nothing is changed. Use it to
	// record an audit event together with the change it describes.
	Tx(ctx context.Context, fn func(Store) error) error

	CreateUser(ctx context.Context, u User) (User, error)
	User(ctx context.Context, id string) (User, error)
	UserByName(ctx context.Context, username string) (User, error)
	// ListUsers sorts by username; Page.After is a username.
	ListUsers(ctx context.Context, page Page) ([]User, error)
	// UpdateUser also ends the sessions of the user when it changes the password or
	// disables the user.
	UpdateUser(ctx context.Context, id string, up UserUpdate, now time.Time) (User, error)

	CreateProject(ctx context.Context, p Project) (Project, error)
	Project(ctx context.Context, id string) (Project, error)
	ProjectBySlug(ctx context.Context, slug string) (Project, error)
	// ListProjects sorts by slug; Page.After is a slug. With a memberID only the projects
	// of that user are returned.
	ListProjects(ctx context.Context, memberID string, page Page) ([]Project, error)
	UpdateProject(ctx context.Context, id string, up ProjectUpdate, now time.Time) (Project, error)
	DeleteProject(ctx context.Context, id string) error

	SetMember(ctx context.Context, projectID, userID string, role authz.ProjectRole) error
	RemoveMember(ctx context.Context, projectID, userID string) error
	ListMembers(ctx context.Context, projectID string) ([]Member, error)
	// Roles returns the roles of a user by project ID.
	Roles(ctx context.Context, userID string) (map[string]authz.ProjectRole, error)

	CreateAPIKey(ctx context.Context, k APIKey) error
	APIKey(ctx context.Context, id string) (APIKey, error)
	ListAPIKeys(ctx context.Context, projectID string) ([]APIKey, error)
	RevokeAPIKey(ctx context.Context, projectID, id string, now time.Time) error
	// RotateAPIKey replaces an active key: next takes its name, role and project, and the
	// old one stops working at oldUntil (or at its own expiry, if earlier).
	RotateAPIKey(ctx context.Context, projectID, id string, next APIKey, oldUntil, now time.Time) (APIKey, error)
	// TouchAPIKey records the use of a key, at most once a minute.
	TouchAPIKey(ctx context.Context, id string, now time.Time) error

	// CreateSession fails with ErrNotFound if the user was disabled or the password is no
	// longer the one with the given hash.
	CreateSession(ctx context.Context, s Session, passwordHash string) error
	// SessionUser returns the user of a valid session; disabled users have none.
	SessionUser(ctx context.Context, tokenHash []byte, now time.Time) (User, error)
	DeleteSession(ctx context.Context, tokenHash []byte) error

	// CountLogin adds a login attempt for the key and returns how many were made in the
	// current window, this one included.
	CountLogin(ctx context.Context, key string, window time.Duration, now time.Time) (int, error)
	// LoginSucceeded forgets the attempts on userKey and takes one back from addrKey.
	LoginSucceeded(ctx context.Context, userKey, addrKey string) error

	// Cleanup deletes expired sessions and the login attempts older than window.
	Cleanup(ctx context.Context, window time.Duration, now time.Time) error

	AppendAudit(ctx context.Context, e AuditEvent) error
	// ListAudit returns the newest events first, optionally of one project; with before > 0
	// only those with a smaller ID.
	ListAudit(ctx context.Context, projectID string, before int64, limit int) ([]AuditEvent, error)
}
