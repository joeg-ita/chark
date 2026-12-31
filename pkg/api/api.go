// Package api defines the requests and responses of the chark server, version 1. The
// OpenAPI document is generated from these types.
package api

import "time"

// Prefix of the paths of this version.
const Prefix = "/api/v1"

// Problem is an error (RFC 9457, application/problem+json).
type Problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Code      string `json:"code"` // stable, for programs
	Detail    string `json:"detail,omitempty"`
	RequestID string `json:"requestId"`
}

// Codes of the problems.
const (
	CodeInvalidRequest      = "invalid_request"
	CodeUnauthenticated     = "unauthenticated"
	CodeForbidden           = "forbidden"
	CodeNotFound            = "not_found"
	CodeMethod              = "method_not_allowed"
	CodeConflict            = "conflict"
	CodeLastAdmin           = "last_system_admin"
	CodeArchived            = "project_archived"
	CodeKeyInactive         = "key_inactive"
	CodeTooManyAttempts     = "too_many_attempts"
	CodeTooLarge            = "too_large"
	CodeMediaType           = "unsupported_media_type"
	CodeQueueFull           = "queue_full"
	CodeStorageFull         = "storage_full"
	CodeScanActive          = "scan_active"
	CodeScanFinished        = "scan_finished"
	CodeNoResult            = "no_result"
	CodeNotConfigured       = "not_configured"
	CodeProviderUnavailable = "identity_provider_unavailable"
	CodeInternal            = "internal"
	CodeUnavailable         = "unavailable"
)

// Status answers the health checks.
type Status struct {
	Status string `json:"status"`
}

// Version of the server.
type Version struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
}

// LoginRequest opens a session.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Cookie puts the token in a cookie that the scripts cannot read, instead of in the answer:
	// it is for the web interface.
	Cookie bool `json:"cookie,omitempty"`
}

// The browser comes back to the client at http://OIDCRedirectHost:<port>OIDCRedirectPath.
const (
	OIDCRedirectHost = "127.0.0.1"
	OIDCRedirectPath = "/callback"
)

// OIDC is what the client needs to log in with the identity provider of the server.
type OIDC struct {
	AuthorizationEndpoint string   `json:"authorizationEndpoint"`
	ClientID              string   `json:"clientId"`
	Scopes                []string `json:"scopes"`
	// RedirectPort is the port on which to wait for the browser; 0 is any.
	RedirectPort int `json:"redirectPort"`
	// WebRedirect is where the browser comes back to for the web interface, if it can be used.
	WebRedirect string `json:"webRedirect,omitempty"`
}

// OIDCLoginRequest carries the code given by the provider, which the server redeems.
type OIDCLoginRequest struct {
	Code        string `json:"code"`
	Verifier    string `json:"verifier"` // PKCE
	Nonce       string `json:"nonce"`
	RedirectURI string `json:"redirectUri"`
	Cookie      bool   `json:"cookie,omitempty"` // as in LoginRequest
}

// LoginResponse carries the token of the session, shown only here.
type LoginResponse struct {
	Username  string    `json:"username"`
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ChangePasswordRequest changes the password of the caller.
type ChangePasswordRequest struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

// Me describes the caller.
type Me struct {
	Kind       string `json:"kind" enum:"user,api-key"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	GlobalRole string `json:"globalRole,omitempty" enum:"system-admin,security-admin,user-admin,auditor"`
	// GroupRoles are the administrative roles given by the groups.
	GroupRoles []string `json:"groupRoles,omitempty"`
	// Groups are those of the user at the last login with the provider or the directory.
	Groups []string `json:"groups,omitempty"`
	// Projects are those on which the caller has a role of its own or by a group.
	Projects []ProjectRole `json:"projects"`
}

// ProjectRole is a role on a project.
type ProjectRole struct {
	Project string `json:"project"`
	Role    string `json:"role" enum:"project-admin,scanner,viewer"`
}

// Plugin is a plugin of the server.
type Plugin struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Kinds       []string `json:"kinds"`
	Active      bool     `json:"active"`
	Formats     []string `json:"formats,omitempty"`
}

// PluginList is the answer of GET /plugins.
type PluginList struct {
	Items []Plugin `json:"items"`
}

// User is a person.
type User struct {
	ID         string     `json:"id"`
	Username   string     `json:"username"`
	Login      string     `json:"login" enum:"password,oidc,ldap"`
	GlobalRole string     `json:"globalRole,omitempty" enum:"system-admin,security-admin,user-admin,auditor"`
	CreatedAt  time.Time  `json:"createdAt"`
	DisabledAt *time.Time `json:"disabledAt,omitempty"`
}

// UserList is a page of users.
type UserList struct {
	Items      []User `json:"items"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// CreateUserRequest creates a user; only a system-admin can set GlobalRole.
type CreateUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	// OIDC is for a user of the identity provider, who has no password here.
	OIDC bool `json:"oidc,omitempty"`
	// LDAP is for a user of the directory, who has no password here.
	LDAP       bool   `json:"ldap,omitempty"`
	GlobalRole string `json:"globalRole,omitempty" enum:"system-admin,security-admin,user-admin,auditor"`
}

// UpdateUserRequest enables or disables a user.
type UpdateUserRequest struct {
	Disabled *bool `json:"disabled"`
}

// SetPasswordRequest resets the password of a user.
type SetPasswordRequest struct {
	Password string `json:"password"`
}

// SetGlobalRoleRequest gives an administrative role to a user or to a group.
type SetGlobalRoleRequest struct {
	Role string `json:"role" enum:"system-admin,security-admin,user-admin,auditor"`
}

// GroupRole is the administrative role of a group.
type GroupRole struct {
	Group string `json:"group"` // oidc:NAME or ldap:NAME
	Role  string `json:"role" enum:"system-admin,security-admin,user-admin,auditor"`
	// Users is how many users were in the group at their last login.
	Users int `json:"users"`
}

// GroupRoleList lists the groups with an administrative role.
type GroupRoleList struct {
	Items []GroupRole `json:"items"`
}

// ProjectSettings can only restrict what the server allows.
type ProjectSettings struct {
	DisabledPlugins []string `json:"disabledPlugins,omitempty"`
	Exclude         []string `json:"exclude,omitempty"`
	MaxDepth        *int     `json:"maxDepth,omitempty"`
	// RetentionDays is after how many days from their end the scans are deleted, 0 for never.
	RetentionDays int `json:"retentionDays,omitempty"`
}

// Project groups scans, members and credentials.
type Project struct {
	ID         string          `json:"id"`
	Slug       string          `json:"slug"`
	Name       string          `json:"name"`
	Settings   ProjectSettings `json:"settings"`
	CreatedAt  time.Time       `json:"createdAt"`
	ArchivedAt *time.Time      `json:"archivedAt,omitempty"`
}

// ProjectList is a page of projects.
type ProjectList struct {
	Items      []Project `json:"items"`
	NextCursor string    `json:"nextCursor,omitempty"`
}

// CreateProjectRequest creates a project; Admin is the username of its first project-admin.
type CreateProjectRequest struct {
	Slug  string `json:"slug"`
	Name  string `json:"name"`
	Admin string `json:"admin,omitempty"`
}

// UpdateProjectRequest changes the fields that are present; Settings is replaced as a whole.
type UpdateProjectRequest struct {
	Name     *string          `json:"name,omitempty"`
	Settings *ProjectSettings `json:"settings,omitempty"`
}

// Member is a user with a role on a project.
type Member struct {
	UserID   string `json:"userId"`
	Username string `json:"username"`
	Role     string `json:"role" enum:"project-admin,scanner,viewer"`
}

// MemberList lists the members of a project.
type MemberList struct {
	Items []Member `json:"items"`
}

// GroupMember is a group with a role on a project.
type GroupMember struct {
	Group string `json:"group"` // oidc:NAME or ldap:NAME
	Role  string `json:"role" enum:"project-admin,scanner,viewer"`
	Users int    `json:"users"`
}

// GroupMemberList lists the groups with a role on a project.
type GroupMemberList struct {
	Items []GroupMember `json:"items"`
}

// SetMemberRequest adds a member, that can be a group, or changes the role.
type SetMemberRequest struct {
	Role string `json:"role" enum:"project-admin,scanner,viewer"`
}

// APIKey is a credential of a project, without its secret.
type APIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role" enum:"scanner,viewer"`
	CreatedBy  string     `json:"createdBy,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
}

// APIKeyList lists the keys of a project.
type APIKeyList struct {
	Items []APIKey `json:"items"`
}

// CreateAPIKeyRequest issues a key; without TTLSeconds the default of the server applies.
type CreateAPIKeyRequest struct {
	Name       string `json:"name"`
	Role       string `json:"role" enum:"scanner,viewer"`
	TTLSeconds int64  `json:"ttlSeconds,omitempty"`
}

// RotateAPIKeyRequest replaces a key. The old one works for GraceSeconds more (default 24
// hours, 0 to revoke it at once).
type RotateAPIKeyRequest struct {
	GraceSeconds *int64 `json:"graceSeconds,omitempty"`
	TTLSeconds   int64  `json:"ttlSeconds,omitempty"`
}

// NewAPIKey is a key just issued: Token is shown only here.
type NewAPIKey struct {
	Token string `json:"token"`
	Key   APIKey `json:"key"`
}

// GitCredential gives access to the private repositories of a host. The token is never shown.
type GitCredential struct {
	Host      string    `json:"host"`
	Username  string    `json:"username"`
	CreatedBy string    `json:"createdBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// GitCredentialList lists the credentials of a project.
type GitCredentialList struct {
	Items []GitCredential `json:"items"`
}

// Policy is a rule in Rego that the scans of a project must respect.
type Policy struct {
	Name string `json:"name"`
	// Global: it is of the server, and every project must respect it.
	Global    bool      `json:"global,omitempty"`
	Rego      string    `json:"rego"`
	CreatedBy string    `json:"createdBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// PolicyList lists the policies of a project, with those of the server, or only the latter.
type PolicyList struct {
	Items []Policy `json:"items"`
}

// SetPolicyRequest adds or replaces a policy.
type SetPolicyRequest struct {
	Rego string `json:"rego"`
}

// TestPolicyRequest is a policy to try on a scan, without saving it.
type TestPolicyRequest struct {
	Rego string `json:"rego"`
}

// PolicyResult is what the policies say about a scan.
type PolicyResult struct {
	// Passed: no policy denies the scan. Without policies it is false.
	Passed     bool              `json:"passed"`
	Policies   []string          `json:"policies"`         // those applied, of the server first
	Global     []string          `json:"global,omitempty"` // which of them are of the server
	Violations []PolicyViolation `json:"violations"`
}

// PolicyViolation is something that a policy does not accept.
type PolicyViolation struct {
	Policy  string `json:"policy"`
	Level   string `json:"level" enum:"deny,warn"` // only deny fails
	Message string `json:"message"`
	Global  bool   `json:"global,omitempty"` // the policy is of the server
	// Exception accepts the violation, that does not fail.
	Exception *Exception `json:"exception,omitempty"`
}

// Exception accepts a violation of a policy until a day.
type Exception struct {
	ID      string `json:"id"`
	Policy  string `json:"policy"`
	Global  bool   `json:"global,omitempty"`
	Message string `json:"message"`
	// Target is the only one for which it counts; every one of the project if it is missing.
	Target    string    `json:"target,omitempty"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"createdBy,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Expired   bool      `json:"expired,omitempty"`
}

// ExceptionList lists the exceptions of a project, the expired ones too.
type ExceptionList struct {
	Items []Exception `json:"items"`
}

// CreateExceptionRequest accepts a violation. Message is that of the violation, whole.
type CreateExceptionRequest struct {
	Policy    string    `json:"policy"`
	Global    bool      `json:"global,omitempty"`
	Message   string    `json:"message"`
	Target    string    `json:"target,omitempty"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Webhook tells another service what gets worse in the targets of a project. The URL is not
// shown, because it is often a secret.
type Webhook struct {
	Name string `json:"name"`
	Host string `json:"host"`
	// Format of the messages: json is a WebhookEvent, signed; slack is a text for Slack and
	// for the services with compatible webhooks.
	Format string `json:"format" enum:"json,slack"`
	// Threshold is the lowest severity to tell about. The exploited vulnerabilities always are;
	// with kev only those.
	Threshold string    `json:"threshold" enum:"critical,high,medium,low,unknown,kev"`
	CreatedBy string    `json:"createdBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
	// Secret verifies the signature of the messages. It is only in the answer to the request
	// that created it.
	Secret string `json:"secret,omitempty"`
}

// WebhookList lists the webhooks of a project.
type WebhookList struct {
	Items []Webhook `json:"items"`
}

// SetWebhookRequest adds or changes a webhook. What is empty stays as it was; for a new one the
// URL is required, the format is json and the threshold high.
type SetWebhookRequest struct {
	URL       string `json:"url,omitempty"`
	Format    string `json:"format,omitempty"`
	Threshold string `json:"threshold,omitempty"`
	NewSecret bool   `json:"newSecret,omitempty"` // replace the secret of the signature
}

// WebhookTest is the outcome of a trial message.
type WebhookTest struct {
	Delivered bool   `json:"delivered"`
	Error     string `json:"error,omitempty"`
}

// WebhookDelivery is a message and how its delivery went.
type WebhookDelivery struct {
	ID        string     `json:"id"`
	Status    string     `json:"status" enum:"waiting,delivered,failed"`
	Attempts  int        `json:"attempts"`
	Error     string     `json:"error,omitempty"` // of the last attempt
	CreatedAt time.Time  `json:"createdAt"`
	NextAt    *time.Time `json:"nextAt,omitempty"` // next attempt
	EndedAt   *time.Time `json:"endedAt,omitempty"`
}

// WebhookDeliveryList lists the deliveries of a webhook, the newest first.
type WebhookDeliveryList struct {
	Items []WebhookDelivery `json:"items"`
}

// Kinds of WebhookEvent.
const (
	EventVulnerabilities = "vulnerabilities"
	EventTest            = "test"
)

// WebhookEvent is what the webhooks receive, in the format json.
type WebhookEvent struct {
	ID      string         `json:"id"` // the same if the message is sent again
	Type    string         `json:"type"`
	At      time.Time      `json:"at"`
	Project WebhookProject `json:"project"`
	// Target and what follows are missing in a test.
	Target string `json:"target,omitempty"`
	Scan   string `json:"scan,omitempty"`
	// Previous is the scan compared with.
	Previous string `json:"previous,omitempty"`
	// Recheck: the server found them by itself, in the components of an earlier scan.
	Recheck bool `json:"recheck,omitempty"`
	// Total can be more than the vulnerabilities listed.
	Total           int                    `json:"total"`
	Vulnerabilities []WebhookVulnerability `json:"vulnerabilities"`
}

// WebhookProject identifies a project.
type WebhookProject struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// WebhookVulnerability is a vulnerability that is new, now known to be exploited, or more severe
// than before.
type WebhookVulnerability struct {
	Change           string   `json:"change" enum:"new,exploited,severity"`
	ID               string   `json:"id"`
	Severity         string   `json:"severity"`
	PreviousSeverity string   `json:"previousSeverity,omitempty"`
	Exploited        bool     `json:"exploited,omitempty"`
	Component        string   `json:"component"`
	Version          string   `json:"version"`
	Fixed            []string `json:"fixed,omitempty"`
	Cause            string   `json:"cause" enum:"components,data"`
}

// VEXDocument is an OpenVEX document of a project: it says which vulnerabilities affect it.
type VEXDocument struct {
	Name       string    `json:"name"`
	Statements int       `json:"statements"`
	CreatedBy  string    `json:"createdBy,omitempty"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// VEXDocumentList lists the VEX documents of a project.
type VEXDocumentList struct {
	Items []VEXDocument `json:"items"`
}

// CryptoContext says what the code cannot say of the cryptography of a project: what it is for,
// for how long the data must stay secret, who can reach it. It changes the priorities and never
// what a profile allows.
type CryptoContext struct {
	Statements []CryptoStatement `json:"statements" yaml:"statements"`
}

// CryptoStatement is about the uses of an asset in some files. It says either that they protect
// nothing (purpose) or how much they protect (lifetime, exposure).
type CryptoStatement struct {
	// Asset is the name of an algorithm, a protocol, a certificate or a key, or the family of its
	// algorithm. * is a wildcard.
	Asset  string `json:"asset" yaml:"asset"`
	Target string `json:"target,omitempty" yaml:"target,omitempty"` // slug; without it, every target
	// Paths are patterns like those that exclude files from a scan: internal/cache/**, *.py; **
	// is every file.
	Paths []string `json:"paths" yaml:"paths"`
	// Purpose is checksum (against errors, not attacks) or identifier (a name for some data), both
	// only for hash functions; unused (nothing runs it) or test (it never sees real data).
	Purpose string `json:"purpose,omitempty" yaml:"purpose,omitempty" enum:"checksum,identifier,unused,test"`
	// Lifetime is for how long the data must stay secret: 15y, 18m.
	Lifetime string `json:"lifetime,omitempty" yaml:"lifetime,omitempty"`
	// Exposure is who can record the traffic or take the data.
	Exposure string `json:"exposure,omitempty" yaml:"exposure,omitempty" enum:"internet,internal,offline"`
	Reason   string `json:"reason" yaml:"reason"`
	Expires  string `json:"expires" yaml:"expires"` // the last day on which it counts: 2027-12-31
}

// CryptoContextInfo describes a document of a project with statements about its cryptography.
type CryptoContextInfo struct {
	Name       string    `json:"name"`
	Statements int       `json:"statements"`
	Expired    int       `json:"expired"` // of Statements
	CreatedBy  string    `json:"createdBy,omitempty"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// CryptoContextList lists the documents of a project.
type CryptoContextList struct {
	Items []CryptoContextInfo `json:"items"`
}

// SetGitCredentialRequest adds or replaces a credential. Most servers ignore the username of
// a token; the default is "git".
type SetGitCredentialRequest struct {
	Username string `json:"username,omitempty"`
	Token    string `json:"token"`
}

// ScanOptions can only restrict what the server allows; Exclude adds to the other patterns.
type ScanOptions struct {
	Exclude        []string `json:"exclude,omitempty"`
	MaxDepth       *int     `json:"maxDepth,omitempty"`
	MaxFileSize    int64    `json:"maxFileSize,omitempty"`
	TimeoutSeconds int64    `json:"timeoutSeconds,omitempty"`
	// AsOf compares the components with the vulnerability data that the server had then.
	AsOf *time.Time `json:"asOf,omitempty"`
	// Platform chooses among those of an image, like "linux/arm64" (default: linux/amd64).
	Platform string `json:"platform,omitempty"`
}

// Target is something scanned in a project: a repository, or the uploads with a name.
type Target struct {
	Slug       string    `json:"slug"`
	Name       string    `json:"name"`
	Repository *GitRepo  `json:"repository,omitempty"`
	LastScan   *LastScan `json:"lastScan,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// LastScan is the newest scan of a target.
type LastScan struct {
	ID        string    `json:"id"`
	Status    string    `json:"status" enum:"queued,running,succeeded,failed,canceled"`
	CreatedAt time.Time `json:"createdAt"`
}

// TargetList is a page of targets.
type TargetList struct {
	Items      []Target `json:"items"`
	NextCursor string   `json:"nextCursor,omitempty"`
}

// CreateTargetRequest adds a target to a project; without Name it is the slug.
type CreateTargetRequest struct {
	Slug       string   `json:"slug"`
	Name       string   `json:"name,omitempty"`
	Repository *GitRepo `json:"repository,omitempty"`
}

// UpdateTargetRequest changes the fields that are present; a Repository with an empty URL
// removes it.
type UpdateTargetRequest struct {
	Name       *string  `json:"name,omitempty"`
	Repository *GitRepo `json:"repository,omitempty"`
}

// GitRepo is a repository to clone; without Ref its default branch is used.
type GitRepo struct {
	URL string `json:"url"`
	Ref string `json:"ref,omitempty"`
}

// GitScanRequest scans a repository (application/json). With only a Target, or a Target and
// a ref, it is the one registered there; with a URL, Target defaults to the one with that
// repository, which is added to the project if missing. With an Image it scans that, and Target
// defaults to its name followed by "-image".
type GitScanRequest struct {
	Target  string       `json:"target,omitempty"`
	Git     *GitRepo     `json:"git,omitempty"`
	Image   *ImageRef    `json:"image,omitempty"` // instead of Git
	Options *ScanOptions `json:"options,omitempty"`
}

// ImageRef is an image of a container in a registry, as Docker writes it: "alpine:3.20",
// "ghcr.io/acme/shop@sha256:…".
type ImageRef struct {
	Ref string `json:"ref"`
}

// ScannedImage is an image and the digest of the manifest that was scanned.
type ScannedImage struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest,omitempty"`
}

// UploadScanRequest describes an upload: it is the part "request" of a multipart/form-data
// body, followed by the part "artifact" with the file. A directory is sent as a tar.gz.
// Target is added to the project if missing; its default comes from Name.
type UploadScanRequest struct {
	Target  string       `json:"target,omitempty"`
	Name    string       `json:"name"` // of the file or directory
	Kind    string       `json:"kind" enum:"file,directory"`
	Options *ScanOptions `json:"options,omitempty"`
}

// Scan is a scan and how it went.
type Scan struct {
	ID         string        `json:"id"`
	Target     string        `json:"target"`
	Name       string        `json:"name"` // of the file, directory, repository or image
	Kind       string        `json:"kind" enum:"file,directory,git,image"`
	SHA256     string        `json:"sha256,omitempty"` // of the upload
	Size       int64         `json:"size,omitempty"`
	Git        *ScannedRepo  `json:"git,omitempty"`
	Image      *ScannedImage `json:"image,omitempty"`
	Options    ScanOptions   `json:"options"`
	CreatedBy  Actor         `json:"createdBy"`
	CreatedAt  time.Time     `json:"createdAt"`
	Status     string        `json:"status" enum:"queued,running,succeeded,failed,canceled"`
	StartedAt  *time.Time    `json:"startedAt,omitempty"`
	FinishedAt *time.Time    `json:"finishedAt,omitempty"`
	Error      string        `json:"error,omitempty"`
	// Vulnerabilities is missing if they were not looked for.
	Vulnerabilities *VulnSummary `json:"vulnerabilities,omitempty"`
	// CheckedAt is the last time that the vulnerabilities were looked for in the result. The
	// server does it again when its data changes, for the last scan of each target.
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	// RecheckOf is the scan whose components were checked again, with another outcome: this one.
	RecheckOf string `json:"recheckOf,omitempty"`
}

// VulnSummary counts the vulnerabilities of a scan by severity, without those that are only
// in components with the scope "excluded" (development dependencies).
type VulnSummary struct {
	Critical  int `json:"critical"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
	Low       int `json:"low"`
	Unknown   int `json:"unknown"`
	Exploited int `json:"exploited"` // those in the CISA KEV catalog, whatever their severity
	// NotAffected are those in a component that is known not to be affected; they are not in
	// the other counts.
	NotAffected int `json:"notAffected,omitempty"`
	// Unchecked are the ecosystems of the target without data, plus "kev" if that is missing.
	Unchecked []string `json:"unchecked,omitempty"`
	// UncheckedComponents were not compared with the data, because their exact name or version is
	// not known; NoneChecked is set if there was nothing to compare.
	UncheckedComponents int  `json:"uncheckedComponents,omitempty"`
	NoneChecked         bool `json:"noneChecked,omitempty"`
}

// ScannedRepo is a repository and the commit that was scanned.
type ScannedRepo struct {
	URL    string `json:"url"`
	Ref    string `json:"ref,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// Actor is who asked for something.
type Actor struct {
	Kind string `json:"kind" enum:"user,api-key,system"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ScanList is a page of scans, the newest first.
type ScanList struct {
	Items      []Scan `json:"items"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// AuditEvent records who did what.
type AuditEvent struct {
	ID         int64             `json:"id"`
	At         time.Time         `json:"at"`
	ActorKind  string            `json:"actorKind"`
	ActorID    string            `json:"actorId"`
	ActorName  string            `json:"actorName"`
	Action     string            `json:"action"`
	ObjectType string            `json:"objectType"`
	ObjectID   string            `json:"objectId"`
	ProjectID  string            `json:"projectId,omitempty"`
	Outcome    string            `json:"outcome" enum:"success,failure,denied"`
	RemoteAddr string            `json:"remoteAddr"`
	Details    map[string]string `json:"details,omitempty"`
}

// AuditList is a page of events, the newest first.
type AuditList struct {
	Items      []AuditEvent `json:"items"`
	NextCursor string       `json:"nextCursor,omitempty"`
}

// ScanDiff is what changed from a scan to another.
type ScanDiff struct {
	From string `json:"from"` // IDs of the scans
	To   string `json:"to"`
	// Unchecked is what could not be compared: ecosystems without vulnerability data, "kev",
	// "vulnerabilities", "cryptography" or "unchecked components". The notes say why.
	Unchecked       []string              `json:"unchecked,omitempty"`
	Notes           []string              `json:"notes,omitempty"`
	Components      []ComponentChange     `json:"components"`
	Vulnerabilities []VulnerabilityChange `json:"vulnerabilities"`
	Cryptography    []CryptoChange        `json:"cryptography"`
}

// ComponentChange is a component that is not the same in the two scans.
type ComponentChange struct {
	Change      string   `json:"change" enum:"added,removed,changed"`
	Ecosystem   string   `json:"ecosystem,omitempty"`
	Name        string   `json:"name"`
	Development bool     `json:"development,omitempty"`
	From        []string `json:"from"` // versions
	To          []string `json:"to"`
}

// SimulationRequest asks what would change in a scan with other versions of its components.
type SimulationRequest struct {
	Upgrades []Upgrade `json:"upgrades,omitempty"`
	// Suggest completes the upgrades: for each component the lowest version known to solve its
	// vulnerabilities, or to offer the post-quantum algorithms that a step of the plan needs.
	Suggest []string `json:"suggest,omitempty" enum:"vulnerabilities,pqc"`
	// Severity is the lowest of the vulnerabilities to solve, all of them if empty.
	Severity string `json:"severity,omitempty" enum:"critical,high,medium,low,unknown"`
}

// Upgrade is another version of a component.
type Upgrade struct {
	Ecosystem string `json:"ecosystem,omitempty"` // needed if more than one has the name
	Component string `json:"component"`           // with or without its group: org.example:lib
	From      string `json:"from,omitempty"`      // the version to replace, every earlier one if empty
	Version   string `json:"version"`
}

// Simulation is what would change with other versions. Nothing is saved.
type Simulation struct {
	Scan     string             `json:"scan"`
	Upgrades []SimulatedUpgrade `json:"upgrades"`
	// Left are the components whose vulnerabilities no suggestion solves.
	Left []SimulationLeft `json:"left"`
	// Before and After count the vulnerabilities, both with the data of today. They are missing
	// if the server has no data.
	Before *VulnSummary `json:"before,omitempty"`
	After  *VulnSummary `json:"after,omitempty"`
	// Vulnerabilities are those resolved, and those that a new version brings.
	Vulnerabilities []VulnerabilityChange `json:"vulnerabilities"`
	// PQC are the steps of the migration plan that depend on a library.
	PQC       []SimulatedStep `json:"pqc"`
	Unchecked []string        `json:"unchecked,omitempty"` // as in ScanDiff
	Notes     []string        `json:"notes,omitempty"`
}

// SimulatedUpgrade is an upgrade with its effect.
type SimulatedUpgrade struct {
	Ecosystem string `json:"ecosystem"`
	Component string `json:"component"`
	From      string `json:"from"`
	To        string `json:"to"`
	Suggested bool   `json:"suggested,omitempty"`
	// Major is set if the first number of the version changes, or the second after a 0: the
	// code may have to change.
	Major      bool `json:"major,omitempty"`
	Places     int  `json:"places"` // where the component is
	Resolves   int  `json:"resolves"`
	Introduces int  `json:"introduces"`
	Enables    int  `json:"enables"` // steps of the plan
}

// SimulationLeft is a component that keeps its vulnerabilities, and why.
type SimulationLeft struct {
	Ecosystem       string   `json:"ecosystem"`
	Component       string   `json:"component"`
	Version         string   `json:"version"`
	Vulnerabilities []string `json:"vulnerabilities"` // IDs
	Reason          string   `json:"reason"`
}

// SimulatedStep is a step of the migration plan.
type SimulatedStep struct {
	Component string   `json:"component,omitempty"` // missing if it is the target itself
	Module    string   `json:"module,omitempty"`
	Kind      string   `json:"kind"`
	Assets    []string `json:"assets"` // names
	// State is ready if a library has already what is needed, enabled if it has with the
	// upgrades, upgradable if another upgrade exists, blocked if none is known. In every case
	// the code is still to change.
	State string `json:"state" enum:"ready,enabled,upgradable,blocked"`
	// With are the libraries that have it, or the versions that would.
	With []string `json:"with,omitempty"`
}

// SearchPlace is where a search found something: a target, by the last result it has.
type SearchPlace struct {
	Project     string `json:"project"` // slug
	ProjectName string `json:"projectName"`
	Target      string `json:"target"` // slug
	TargetName  string `json:"targetName"`
	Scan        string `json:"scan"`
}

// SearchCoverage says what a search could not see.
type SearchCoverage struct {
	Targets    int `json:"targets"`    // those with a result
	NotIndexed int `json:"notIndexed"` // the last result is not searchable yet, or cannot be read
	Unchecked  int `json:"unchecked"`  // there was no vulnerability data for some components
	// NoCryptography counts the targets whose cryptography was not looked for.
	NoCryptography int `json:"noCryptography"`
}

// CryptoMatch is something cryptographic that a target uses.
type CryptoMatch struct {
	SearchPlace
	Type      string `json:"type" enum:"algorithm,certificate,protocol,related-crypto-material"`
	Name      string `json:"name"`
	Algorithm string `json:"algorithm,omitempty"` // of a certificate or a key
	Quantum   string `json:"quantum" enum:"vulnerable,hybrid,resistant,weak,unknown"`
	// Fingerprint is the SHA-256 of a certificate, or of the public key of a key.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Component is who uses it. It is missing if it is the target itself.
	Component string `json:"component,omitempty"`
	Version   string `json:"version,omitempty"`
	// Library is what the code calls, if it is known.
	Library        string `json:"library,omitempty"`
	LibraryVersion string `json:"libraryVersion,omitempty"`
	Places         int    `json:"places"`           // how many
	Linked         bool   `json:"linked,omitempty"` // only linked in a binary
	Development    bool   `json:"development,omitempty"`
}

// TrustMap says which targets share a key, which certificates are signed by which key, and in
// what order the targets can change them.
type TrustMap struct {
	Groups []TrustGroup `json:"groups"`
	// Hidden counts the groups left out because there is nothing to coordinate: the keys of a
	// single target, and the public authorities whose certificates are in more than one.
	Hidden int `json:"hidden,omitempty"`
	// More counts the groups left out because they are too many.
	More int `json:"more,omitempty"`
	// UnknownKeys counts the private keys that could be any: encrypted ones do not say which is
	// their public key.
	UnknownKeys int `json:"unknownKeys,omitempty"`
	// ScanAgain counts the targets with certificates of which the key is not known, because an
	// older version made the scan.
	ScanAgain int `json:"scanAgain,omitempty"`
	// Unchecked counts the certificates of which nobody looked for the signer, because too many
	// have the same names.
	Unchecked int `json:"unchecked,omitempty"`
	// EveryProject is false if there may be projects that the caller cannot see.
	EveryProject bool           `json:"everyProject"`
	Coverage     SearchCoverage `json:"coverage"`
}

// TrustGroup is a set of keys that depend on each other: those that sign and what they sign.
type TrustGroup struct {
	Keys  []TrustKey  `json:"keys"`
	Links []TrustLink `json:"links,omitempty"`
	// Order is how to replace the keys that a quantum computer breaks, or that are weak. It is
	// missing if there are none.
	Order []TrustStep `json:"order,omitempty"`
}

// TrustKey is a public key, with who has it.
type TrustKey struct {
	Fingerprint  string             `json:"fingerprint"` // SHA-256 of the public key
	Name         string             `json:"name"`
	Algorithm    string             `json:"algorithm,omitempty"`
	Quantum      string             `json:"quantum" enum:"vulnerable,hybrid,resistant,weak,unknown"`
	Certificates []TrustCertificate `json:"certificates,omitempty"`
	Holders      []TrustHolder      `json:"holders"`
	// Shared is set if the private key is in more than one target.
	Shared bool `json:"shared,omitempty"`
}

// TrustCertificate is a certificate of a key.
type TrustCertificate struct {
	Fingerprint string     `json:"fingerprint"` // SHA-256
	Subject     string     `json:"subject"`
	Issuer      string     `json:"issuer"`
	NotAfter    *time.Time `json:"notAfter,omitempty"`
	CA          bool       `json:"ca,omitempty"`
}

// TrustHolder is a target that has a key.
type TrustHolder struct {
	SearchPlace
	Private     bool   `json:"private,omitempty"`   // it has also the private key
	Encrypted   bool   `json:"encrypted,omitempty"` // the private key is
	Location    string `json:"location"`            // the first; of the private key, if there is one
	Places      int    `json:"places"`              // how many
	Development bool   `json:"development,omitempty"`
}

// TrustLink says that a key signed a certificate of another one.
type TrustLink struct {
	Issuer      string `json:"issuer"`      // fingerprint of the key
	Subject     string `json:"subject"`     // fingerprint of the key
	Certificate string `json:"certificate"` // fingerprint of the certificate
	// Verified is set if the signature was checked. Otherwise only the names correspond.
	Verified bool `json:"verified"`
}

// TrustStep is something to do before the steps that follow.
type TrustStep struct {
	// Action is accept (trust also the new keys, next to the old ones), replace (start using the
	// new key and its certificate, which can be made before) or retire (stop trusting the old keys).
	Action string        `json:"action" enum:"accept,replace,retire"`
	Keys   []string      `json:"keys"` // fingerprints
	Places []SearchPlace `json:"places,omitempty"`
	// Missing are the keys to replace of which no target has the private key.
	Missing []string `json:"missing,omitempty"`
}

// CryptoMatchList is a page of matches, by project and target.
type CryptoMatchList struct {
	Items      []CryptoMatch  `json:"items"`
	NextCursor string         `json:"nextCursor,omitempty"`
	Coverage   SearchCoverage `json:"coverage"`
}

// ComponentMatch is a component of a target.
type ComponentMatch struct {
	SearchPlace
	Ecosystem   string `json:"ecosystem,omitempty"`
	Component   string `json:"component"`
	Version     string `json:"version,omitempty"`
	PURL        string `json:"purl,omitempty"`
	Development bool   `json:"development,omitempty"`
}

// ComponentMatchList is a page of matches, by project and target.
type ComponentMatchList struct {
	Items      []ComponentMatch `json:"items"`
	NextCursor string           `json:"nextCursor,omitempty"`
	Coverage   SearchCoverage   `json:"coverage"`
	// NotCompared counts the components left out because their version cannot be compared.
	NotCompared int `json:"notCompared,omitempty"`
}

// VulnerabilityMatch is a vulnerability of a component of a target.
type VulnerabilityMatch struct {
	SearchPlace
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Exploited   bool     `json:"exploited,omitempty"`
	Ecosystem   string   `json:"ecosystem,omitempty"`
	Component   string   `json:"component"`
	Version     string   `json:"version,omitempty"`
	Fixed       []string `json:"fixed,omitempty"`
	Development bool     `json:"development,omitempty"`
	// Assessment is a status of VEX; with not_affected and fixed the target is not at risk.
	Assessment string `json:"assessment,omitempty"`
}

// VulnerabilityMatchList is a page of matches, by project and target.
type VulnerabilityMatchList struct {
	Items      []VulnerabilityMatch `json:"items"`
	NextCursor string               `json:"nextCursor,omitempty"`
	Coverage   SearchCoverage       `json:"coverage"`
}

// VulnerabilityChange is a vulnerability of a component that is only in one of the scans, or
// that is now known to be exploited.
type VulnerabilityChange struct {
	Change      string   `json:"change" enum:"new,exploited,resolved"`
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Exploited   bool     `json:"exploited,omitempty"`
	Component   string   `json:"component"`
	Version     string   `json:"version"`
	Fixed       []string `json:"fixed,omitempty"`
	Development bool     `json:"development,omitempty"`
	// Cause tells a change of the components from one of what is known about them.
	Cause string `json:"cause" enum:"components,data"`
}

// CryptoChange is a use of cryptography that is only in one of the scans.
type CryptoChange struct {
	Change    string `json:"change" enum:"added,removed"`
	Asset     string `json:"asset"`
	Type      string `json:"type"`
	Quantum   string `json:"quantum,omitempty"` // vulnerable, hybrid, resistant, weak, unknown
	Component string `json:"component,omitempty"`
	Target    bool   `json:"target,omitempty"` // used by the target itself, not by a component
	Linked    bool   `json:"linked,omitempty"` // only linked in a binary
	// Harmless: the project declares that every use of it protects nothing.
	Harmless bool `json:"harmless,omitempty"`
	// Regression: something weak, or that a quantum computer breaks, was not used before.
	Regression bool `json:"regression,omitempty"`
}
