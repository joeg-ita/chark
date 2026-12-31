// Package store defines the persistent data of the server and the interface to it.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/pkg/model"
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
	// ErrQueueFull: too many scans are waiting.
	ErrQueueFull = errors.New("too many scans are waiting: try again later")
	// ErrProjectQueue: the project has its share of the queue.
	ErrProjectQueue = errors.New("this project has too many scans waiting: try again later")
	// ErrFinished: the scan has already ended.
	ErrFinished = errors.New("the scan has already ended")
	// ErrActive: the scan has not ended yet.
	ErrActive = errors.New("the scan has not ended yet")
)

// Login is how a user proves who they are.
type Login string

// Ways to log in. The last two are also the sources of the groups.
const (
	LoginPassword Login = "password"
	LoginOIDC     Login = "oidc"
	LoginLDAP     Login = "ldap"
)

// External reports whether somebody else than this server knows the user.
func (l Login) External() bool { return l == LoginOIDC || l == LoginLDAP }

// Group is a group of the identity provider or of the directory. Here it is only a name.
type Group struct {
	Source Login  `db:"source"`
	Name   string `db:"name"`
}

// GroupRole is what a group can do on the server.
type GroupRole struct {
	Group
	Role authz.GlobalRole `db:"role"`
	// Users is how many enabled users were in the group at their last login. Filled when reading.
	Users int `db:"users"`
}

// GroupMember is what a group can do on a project.
type GroupMember struct {
	Group
	Role  authz.ProjectRole `db:"role"`
	Users int               `db:"users"`
}

// Roles are those of a user, by themselves and by the groups.
type Roles struct {
	ByGroup  []authz.GlobalRole
	Projects map[string]authz.ProjectRole // by project ID, the highest
}

// Identity is who a user is for the provider or for the directory.
type Identity struct {
	Login   Login
	Issuer  string
	Subject string
}

// Known is a user with an identity.
type Known struct {
	UserID   string `db:"user_id"`
	Username string `db:"username"`
	Subject  string `db:"subject"`
}

// User is a person.
type User struct {
	ID           string           `db:"id"`
	Username     string           `db:"username"`
	Login        Login            `db:"login"`
	PasswordHash string           `db:"password_hash"` // "" unless Login is LoginPassword
	GlobalRole   authz.GlobalRole `db:"global_role"`
	CreatedAt    time.Time        `db:"created_at"`
	DisabledAt   *time.Time       `db:"disabled_at"`
}

// UserUpdate holds the changes to a user; nil fields are left alone.
type UserUpdate struct {
	Disabled *bool
	// PasswordHash makes the user log in with a password. Login makes them log in elsewhere,
	// without a password. Both forget the identity and the groups that the user had.
	PasswordHash *string
	Login        Login
	GlobalRole   *authz.GlobalRole // "" removes the role
	// OnlyWithoutRole makes the update fail with ErrProtected if the user has a global
	// role, also by a group. It is checked in the same transaction, for callers that are not system-admin.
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

// GitCredential gives access to the private repositories of a host.
type GitCredential struct {
	ProjectID     string    `db:"project_id"`
	Host          string    `db:"host"`
	Username      string    `db:"username"`
	Token         []byte    `db:"token"`           // encrypted
	CreatedBy     string    `db:"created_by"`      // user ID, "" if the user no longer exists
	CreatedByName string    `db:"created_by_name"` // filled when reading
	UpdatedAt     time.Time `db:"updated_at"`
}

// VEXDocument is what a project says about its vulnerabilities, in the OpenVEX format.
type VEXDocument struct {
	ProjectID     string    `db:"project_id"`
	Name          string    `db:"name"`
	Data          []byte    `db:"data"`
	Statements    int       `db:"statements"`
	CreatedBy     string    `db:"created_by"`      // user ID, "" if the user no longer exists
	CreatedByName string    `db:"created_by_name"` // filled when reading
	UpdatedAt     time.Time `db:"updated_at"`
}

// CryptoContext is what a project says about its cryptography: an api.CryptoContext in JSON.
type CryptoContext struct {
	ProjectID     string    `db:"project_id"`
	Name          string    `db:"name"`
	Data          []byte    `db:"data"`
	CreatedBy     string    `db:"created_by"`      // user ID, "" if the user no longer exists
	CreatedByName string    `db:"created_by_name"` // filled when reading
	UpdatedAt     time.Time `db:"updated_at"`
}

// Policy is a rule in Rego that the scans of a project must respect.
type Policy struct {
	ProjectID     string    `db:"project_id"` // "" for a policy of the server, that is of every project
	Name          string    `db:"name"`
	Rego          string    `db:"rego"`
	CreatedBy     string    `db:"created_by"`      // user ID, "" if the user no longer exists
	CreatedByName string    `db:"created_by_name"` // filled when reading
	UpdatedAt     time.Time `db:"updated_at"`
}

// Exception accepts a violation of a policy until a day.
type Exception struct {
	ID            string    `db:"id"`
	ProjectID     string    `db:"project_id"`
	TargetID      string    `db:"target_id"` // "" for every target of the project
	Target        string    `db:"target"`    // its slug, filled when reading
	Policy        string    `db:"policy"`
	Global        bool      `db:"global"` // the policy is of the server
	Message       string    `db:"message"`
	Reason        string    `db:"reason"`
	CreatedBy     string    `db:"created_by"`
	CreatedByName string    `db:"created_by_name"`
	CreatedAt     time.Time `db:"created_at"`
	ExpiresAt     time.Time `db:"expires_at"`
}

// Webhook is a service told when something gets worse in the targets of a project.
type Webhook struct {
	ProjectID     string    `db:"project_id"`
	Name          string    `db:"name"`
	Host          string    `db:"host"`
	Sealed        []byte    `db:"sealed"` // URL and secret, encrypted
	Format        string    `db:"format"`
	Threshold     string    `db:"threshold"`
	CreatedBy     string    `db:"created_by"`      // user ID, "" if the user no longer exists
	CreatedByName string    `db:"created_by_name"` // filled when reading
	UpdatedAt     time.Time `db:"updated_at"`
}

// Delivery is a message for a webhook.
type Delivery struct {
	ID        string     `db:"id"`
	ProjectID string     `db:"project_id"`
	Webhook   string     `db:"webhook"`
	Body      []byte     `db:"body"`
	CreatedAt time.Time  `db:"created_at"`
	Attempts  int        `db:"attempts"`
	NextAt    *time.Time `db:"next_at"`  // nil when it is over
	EndedAt   *time.Time `db:"ended_at"` // nil until then
	Error     string     `db:"error"`    // of the last attempt; "" at the end means delivered
}

// Target is something scanned in a project.
type Target struct {
	ID        string    `db:"id"`
	ProjectID string    `db:"project_id"`
	Slug      string    `db:"slug"`
	Name      string    `db:"name"`
	RepoURL   string    `db:"repo_url"` // "" if it is not a repository
	RepoRef   string    `db:"repo_ref"`
	RepoKey   string    `db:"repo_key"` // identifies the repository
	CreatedAt time.Time `db:"created_at"`
	// The newest scan, filled when reading.
	LastScanID     string     `db:"last_scan_id"`
	LastScanStatus Status     `db:"last_scan_status"`
	LastScanAt     *time.Time `db:"last_scan_at"`
}

// Kinds of scan.
const (
	KindFile      = "file"
	KindDirectory = "directory"
	KindGit       = "git"
	KindImage     = "image"
)

// Status of a scan.
type Status string

// Statuses. The last three are final.
const (
	Queued    Status = "queued"
	Running   Status = "running"
	Succeeded Status = "succeeded"
	Failed    Status = "failed"
	Canceled  Status = "canceled"
)

// Finished reports whether the status is final.
func (s Status) Finished() bool { return s == Succeeded || s == Failed || s == Canceled }

// Scan is a request to scan something, and how it went.
type Scan struct {
	ID              string          `db:"id"`
	Seq             int64           `db:"seq"`
	ProjectID       string          `db:"project_id"`
	CreatedByKind   authz.Kind      `db:"created_by_kind"`
	CreatedByID     string          `db:"created_by_id"`
	CreatedByName   string          `db:"created_by_name"`
	CreatedAt       time.Time       `db:"created_at"`
	TargetID        string          `db:"target_id"`
	Target          string          `db:"target"` // slug of the target, filled when reading
	Name            string          `db:"name"`   // of the file, directory or repository
	Kind            string          `db:"kind"`
	Upload          string          `db:"upload"`
	SHA256          string          `db:"sha256"`
	Size            int64           `db:"size"`
	GitURL          string          `db:"git_url"`
	GitRef          string          `db:"git_ref"`
	GitCommit       string          `db:"git_commit"`
	ImageRef        string          `db:"image_ref"`
	ImageDigest     string          `db:"image_digest"`
	Options         json.RawMessage `db:"options"`
	Status          Status          `db:"status"`
	Error           string          `db:"error"`
	StartedAt       *time.Time      `db:"started_at"`
	FinishedAt      *time.Time      `db:"finished_at"`
	Attempts        int             `db:"attempts"`
	Lease           string          `db:"lease"`
	LeaseUntil      *time.Time      `db:"lease_until"`
	CancelRequested bool            `db:"cancel_requested"`
	Vulnerabilities json.RawMessage `db:"vulnerabilities"` // an api.VulnSummary, or null
	// CheckedAt is the last time that the result was compared with the vulnerability data.
	CheckedAt *time.Time `db:"checked_at"`
	// RecheckOf is the scan with the previous outcome, if this one comes from its result and
	// not from the target. It may no longer exist.
	RecheckOf string `db:"recheck_of"`
}

// Quota is how much of the queue can be used; 0 is no limit.
type Quota struct {
	Queue        int   // scans waiting, of all the projects
	ProjectQueue int   // of one project
	ProjectBytes int64 // of the uploads of one project, waiting or being scanned
}

// ScanOutcome is how a scan ended.
type ScanOutcome struct {
	Status    Status
	Error     string
	GitCommit string
	// ImageDigest is that of the manifest of an image downloaded from a registry.
	ImageDigest string
	Result      []byte // only if it succeeded
	// Vulnerabilities is an api.VulnSummary, nil if they were not looked for.
	Vulnerabilities json.RawMessage
	// VulnVersion is that of the vulnerability data, read before using it.
	VulnVersion int64
	// Deliveries are the messages about it, saved together by FinishScan.
	Deliveries []Delivery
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
	// IdentityUser returns the enabled user with an identity, and locks it until the end of the
	// transaction. If there is none, the identity is given to the user with that name, when they
	// log in that way and have no identity yet; or, with create, to a new user (created).
	// Otherwise it fails with ErrNotFound. An empty username matches nobody.
	IdentityUser(ctx context.Context, id Identity, username string, create bool, now time.Time) (u User, created bool, err error)
	// WithSessions returns the users who log in that way and have an open session.
	WithSessions(ctx context.Context, login Login, now time.Time) ([]Known, error)
	// EndSessions ends the sessions of a user and forgets their groups.
	EndSessions(ctx context.Context, userID string) error
	// SetGroups replaces the groups of a user, who must log in in that way.
	SetGroups(ctx context.Context, userID string, source Login, names []string) error

	// SetGroupRole gives an administrative role to a group.
	SetGroupRole(ctx context.Context, g Group, role authz.GlobalRole) error
	RemoveGroupRole(ctx context.Context, g Group) error
	ListGroupRoles(ctx context.Context) ([]GroupRole, error)

	CreateProject(ctx context.Context, p Project) (Project, error)
	Project(ctx context.Context, id string) (Project, error)
	ProjectBySlug(ctx context.Context, slug string) (Project, error)
	// ListProjects sorts by slug; Page.After is a slug. Unless all is true only
	// the projects in ids are returned.
	ListProjects(ctx context.Context, all bool, ids []string, page Page) ([]Project, error)
	UpdateProject(ctx context.Context, id string, up ProjectUpdate, now time.Time) (Project, error)
	DeleteProject(ctx context.Context, id string) error

	SetMember(ctx context.Context, projectID, userID string, role authz.ProjectRole) error
	RemoveMember(ctx context.Context, projectID, userID string) error
	ListMembers(ctx context.Context, projectID string) ([]Member, error)
	SetGroupMember(ctx context.Context, projectID string, g Group, role authz.ProjectRole) error
	RemoveGroupMember(ctx context.Context, projectID string, g Group) error
	ListGroupMembers(ctx context.Context, projectID string) ([]GroupMember, error)
	// Roles returns the roles of a user, besides the administrative one that is in User.
	Roles(ctx context.Context, userID string) (Roles, error)
	// Groups returns the names of the groups of a user.
	Groups(ctx context.Context, userID string) ([]string, error)

	CreateAPIKey(ctx context.Context, k APIKey) error
	APIKey(ctx context.Context, id string) (APIKey, error)
	ListAPIKeys(ctx context.Context, projectID string) ([]APIKey, error)
	RevokeAPIKey(ctx context.Context, projectID, id string, now time.Time) error
	// RotateAPIKey replaces an active key: next takes its name, role and project, and the
	// old one stops working at oldUntil (or at its own expiry, if earlier).
	RotateAPIKey(ctx context.Context, projectID, id string, next APIKey, oldUntil, now time.Time) (APIKey, error)
	// TouchAPIKey records the use of a key, at most once a minute.
	TouchAPIKey(ctx context.Context, id string, now time.Time) error

	// CreateSession fails with ErrNotFound if the user was disabled, or logs in in another way
	// or with another password than u.
	CreateSession(ctx context.Context, s Session, u User) error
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

	// SetGitCredential adds or replaces the credential of a host.
	SetGitCredential(ctx context.Context, c GitCredential) error
	GitCredential(ctx context.Context, projectID, host string) (GitCredential, error)
	ListGitCredentials(ctx context.Context, projectID string) ([]GitCredential, error)
	DeleteGitCredential(ctx context.Context, projectID, host string) error

	// SetVEX adds or replaces a document.
	SetVEX(ctx context.Context, d VEXDocument) error
	VEX(ctx context.Context, projectID, name string) (VEXDocument, error)
	ListVEX(ctx context.Context, projectID string) ([]VEXDocument, error)
	DeleteVEX(ctx context.Context, projectID, name string) error

	// SetCryptoContext adds or replaces a document.
	SetCryptoContext(ctx context.Context, c CryptoContext) error
	CryptoContext(ctx context.Context, projectID, name string) (CryptoContext, error)
	ListCryptoContexts(ctx context.Context, projectID string) ([]CryptoContext, error)
	DeleteCryptoContext(ctx context.Context, projectID, name string) error

	// SetPolicy adds or replaces a policy. Without a project they are those of the server.
	SetPolicy(ctx context.Context, p Policy) error
	ListPolicies(ctx context.Context, projectID string) ([]Policy, error)
	// DeletePolicy also deletes its exceptions: they were not for another policy with that name.
	DeletePolicy(ctx context.Context, projectID, name string) error
	CreateException(ctx context.Context, e Exception) (Exception, error)
	// ListExceptions returns also the expired ones, the last to expire first.
	ListExceptions(ctx context.Context, projectID string) ([]Exception, error)
	DeleteException(ctx context.Context, projectID, id string) (Exception, error)

	// SetWebhook adds or replaces a webhook.
	SetWebhook(ctx context.Context, w Webhook) error
	Webhook(ctx context.Context, projectID, name string) (Webhook, error)
	ListWebhooks(ctx context.Context, projectID string) ([]Webhook, error)
	// DeleteWebhook deletes also its deliveries.
	DeleteWebhook(ctx context.Context, projectID, name string) error
	// AddDelivery adds a message to send; nothing happens if the webhook no longer exists.
	AddDelivery(ctx context.Context, d Delivery) error
	// ClaimDelivery returns a message to send now, counting the attempt. Unless FinishDelivery
	// is called it can be claimed again after until. ErrNotFound means that there is none.
	ClaimDelivery(ctx context.Context, until, now time.Time) (Delivery, error)
	// FinishDelivery records NextAt, EndedAt and Error of the attempt that was claimed.
	FinishDelivery(ctx context.Context, d Delivery) error
	// ListDeliveries returns the newest first.
	ListDeliveries(ctx context.Context, projectID, webhook string, limit int) ([]Delivery, error)
	// DeleteOldDeliveries deletes those that ended before a time.
	DeleteOldDeliveries(ctx context.Context, before time.Time) error

	CreateTarget(ctx context.Context, t Target) (Target, error)
	// EnsureTarget returns the target with the slug of t, which it creates if missing.
	EnsureTarget(ctx context.Context, t Target) (out Target, created bool, err error)
	Target(ctx context.Context, projectID, slug string) (Target, error)
	// TargetByRepo returns a target with the repository; the one with that ref if there are
	// more, otherwise the oldest.
	TargetByRepo(ctx context.Context, projectID, key, ref string) (Target, error)
	// ListTargets sorts by slug; Page.After is a slug.
	ListTargets(ctx context.Context, projectID string, page Page) ([]Target, error)
	// UpdateTarget changes the name and the repository.
	UpdateTarget(ctx context.Context, t Target) (Target, error)
	// DeleteTarget deletes also its scans; it fails with ErrActive if one has not ended.
	DeleteTarget(ctx context.Context, projectID, slug string) error

	// CreateScan adds a scan to the queue; it fails with ErrQueueFull or ErrProjectQueue if the
	// quota is over.
	CreateScan(ctx context.Context, s Scan, quota Quota) (Scan, error)
	// CheckQuota fails as CreateScan would, for a scan with an upload of that size.
	CheckQuota(ctx context.Context, projectID string, size int64, quota Quota) error
	// CountQueued returns how many scans are waiting.
	CountQueued(ctx context.Context) (int, error)
	Scan(ctx context.Context, projectID, id string) (Scan, error)
	// ListScans returns the newest scans of a project first; with a targetID only those of
	// that target, with before > 0 only those with a smaller Seq.
	ListScans(ctx context.Context, projectID, targetID string, before int64, limit int) ([]Scan, error)
	// ScanResult returns the result of a scan that succeeded.
	ScanResult(ctx context.Context, id string) ([]byte, error)
	// PreviousScan returns the last result of the same target before a scan, by the age of what
	// they read. Those as of a past date do not count.
	PreviousScan(ctx context.Context, id string) (Scan, error)
	// CancelScan cancels a waiting scan, or asks the worker of a running one to stop.
	CancelScan(ctx context.Context, projectID, id string, now time.Time) (Scan, error)
	// DeleteScan deletes a finished scan and its result.
	DeleteScan(ctx context.Context, projectID, id string) error

	// DeleteOldScans deletes the scans that ended before the retention of their project (the
	// setting retentionDays), except in the archived ones, some at a time. It returns how
	// many there were for each project ID.
	DeleteOldScans(ctx context.Context, now time.Time) (map[string]int, error)

	// ClaimScan gives a waiting scan to a worker, which holds it with the given
	// unique lease until the given time. ErrNotFound means that there is none.
	// The projects take turns: first the one with fewer scans running, then the one that has
	// been waiting for longer since its last one. With maxRunning > 0 a project has no more
	// than those at once.
	ClaimScan(ctx context.Context, lease string, until, now time.Time, maxRunning int) (Scan, error)
	// RenewScan extends the lease and reports whether the scan must stop. ErrNotFound means
	// that the worker no longer holds it.
	RenewScan(ctx context.Context, lease string, until time.Time) (cancel bool, err error)
	// FinishScan records the outcome, if the worker still holds the scan.
	FinishScan(ctx context.Context, lease string, o ScanOutcome, now time.Time) error
	// ReleaseScan puts the scan back in the queue, as if the worker had never taken it.
	ReleaseScan(ctx context.Context, lease string, now time.Time) error
	// ExpireScans handles the scans whose worker disappeared: they go back in the queue, but
	// only once; then they fail. It returns how many there were.
	ExpireScans(ctx context.Context, now time.Time) (int, error)
	// ActiveScans returns the scans waiting or running, of every project.
	ActiveScans(ctx context.Context) ([]Scan, error)

	// VulnVersion counts the loads of the vulnerability data, and says how long ago the last
	// one was. It is 0 if there is no data.
	VulnVersion(ctx context.Context) (version int64, age time.Duration, err error)
	// ClaimRecheck returns the current result of a target that has not seen a version of the
	// vulnerability data, and locks it until the end of the transaction. ErrNotFound means that
	// there is none. The scans as of a past date and the archived projects are left alone.
	ClaimRecheck(ctx context.Context, version int64) (Scan, error)
	// FinishRecheck records that a scan has seen a version of the data. If the outcome is
	// another one, it becomes a new scan (created) by the given actor.
	FinishRecheck(ctx context.Context, id string, version int64, now time.Time, o *ScanOutcome, by string) (created Scan, err error)

	// ClaimIndex returns the last result of a target that is not indexed in a format, and locks
	// it until the end of the transaction. ErrNotFound means that there is none.
	ClaimIndex(ctx context.Context, format int) (Scan, error)
	// SetIndex replaces what is indexed of the target of a scan.
	SetIndex(ctx context.Context, sc Scan, x ScanIndex) error
	SearchCoverage(ctx context.Context, in Scope, format int) (Coverage, error)
	// ComponentVersions returns the versions of the components selected; q.Versions is ignored.
	ComponentVersions(ctx context.Context, in Scope, q ComponentQuery, limit int) ([]PackageVersion, error)
	// The searches sort by the Key of the matches; after is that
	// of the last one of the previous page.
	SearchComponents(ctx context.Context, in Scope, q ComponentQuery, after []string, limit int) ([]ComponentMatch, error)
	SearchVulnerabilities(ctx context.Context, in Scope, q VulnerabilityQuery, after []string, limit int) ([]VulnerabilityMatch, error)
	SearchCrypto(ctx context.Context, in Scope, q CryptoQuery, after []string, limit int) ([]CryptoMatch, error)
	// Trust returns the certificates and the keys, always in the same order.
	Trust(ctx context.Context, in Scope, limit int) ([]TrustMatch, error)
	// TrustProofs returns what it takes to check the signatures of some certificates, by SHA-256.
	TrustProofs(ctx context.Context, in Scope, certificates []string) (map[string]model.CertificateProof, error)

	AppendAudit(ctx context.Context, e AuditEvent) error
	// ListAudit returns the newest events first, optionally of one project; with before > 0
	// only those with a smaller ID.
	ListAudit(ctx context.Context, projectID string, before int64, limit int) ([]AuditEvent, error)
}
