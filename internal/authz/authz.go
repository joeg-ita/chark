// Package authz decides who can do what. Can is the only place where a permission is
// granted; whatever is not granted explicitly is denied.
package authz

import "slices"

// GlobalRole is an administrative role on the whole server ("" = none).
type GlobalRole string

// Global roles.
const (
	SystemAdmin   GlobalRole = "system-admin"   // everything
	SecurityAdmin GlobalRole = "security-admin" // the policies of the server and the exceptions
	UserAdmin     GlobalRole = "user-admin"     // users without a global role
	Auditor       GlobalRole = "auditor"        // reads everything, writes nothing
)

// Valid reports whether r is a known role; "" (no role) is not.
func (r GlobalRole) Valid() bool {
	return r == SystemAdmin || r == SecurityAdmin || r == UserAdmin || r == Auditor
}

// ProjectRole is a role on one project.
type ProjectRole string

// Project roles.
const (
	ProjectAdmin ProjectRole = "project-admin"
	Scanner      ProjectRole = "scanner"
	Viewer       ProjectRole = "viewer"
)

// Valid reports whether r is a known role.
func (r ProjectRole) Valid() bool { return r == ProjectAdmin || r == Scanner || r == Viewer }

// Highest returns the role that can do more: each one includes the next.
func (r ProjectRole) Highest(o ProjectRole) ProjectRole {
	for _, v := range []ProjectRole{ProjectAdmin, Scanner, Viewer} {
		if r == v || o == v {
			return v
		}
	}
	return ""
}

// ValidForKey reports whether an API key can have the role: never an administrative one, so
// a key cannot issue other keys.
func (r ProjectRole) ValidForKey() bool { return r == Scanner || r == Viewer }

// Permission is an action on the server or on a project.
type Permission string

// Permissions on the server.
const (
	UsersRead       Permission = "users:read"
	UsersWrite      Permission = "users:write" // see also CanManageUser
	GlobalRoleWrite Permission = "users:role"
	ProjectsManage  Permission = "projects:manage" // create, archive, delete
	AuditRead       Permission = "audit:read"
	// GlobalPoliciesWrite is for the policies of the server, which every project must respect,
	// and for the exceptions to them.
	GlobalPoliciesWrite Permission = "global-policies:write"
)

// Permissions on a project.
const (
	ProjectRead         Permission = "project:read"
	ProjectWrite        Permission = "project:write"
	TargetsWrite        Permission = "targets:write" // a scan can add a target without it
	MembersRead         Permission = "members:read"
	MembersWrite        Permission = "members:write"
	KeysRead            Permission = "keys:read"
	KeysWrite           Permission = "keys:write"
	KeysRevoke          Permission = "keys:revoke"
	GitCredentialsRead  Permission = "git-credentials:read"
	GitCredentialsWrite Permission = "git-credentials:write"
	VEXRead             Permission = "vex:read"
	VEXWrite            Permission = "vex:write" // it hides vulnerabilities from the gates
	ContextRead         Permission = "context:read"
	ContextWrite        Permission = "context:write" // it changes what the policies see of the cryptography
	PoliciesRead        Permission = "policies:read"
	PoliciesWrite       Permission = "policies:write"
	PoliciesTry         Permission = "policies:try" // on a scan, without saving
	ExceptionsRead      Permission = "exceptions:read"
	ExceptionsWrite     Permission = "exceptions:write" // those to the policies of the server need GlobalPoliciesWrite too
	WebhooksRead        Permission = "webhooks:read"
	WebhooksWrite       Permission = "webhooks:write"
	ScansRead           Permission = "scans:read"
	ScansCreate         Permission = "scans:create" // and cancel one's own
	ScansManage         Permission = "scans:manage" // cancel and delete any
)

// ServerPermissions are the permissions that do not refer to a project.
var ServerPermissions = []Permission{UsersRead, UsersWrite, GlobalRoleWrite, ProjectsManage, AuditRead, GlobalPoliciesWrite}

var projectReads = []Permission{ProjectRead, VEXRead, ContextRead, PoliciesRead, ExceptionsRead, ScansRead}
var projectAdminReads = []Permission{MembersRead, KeysRead, GitCredentialsRead, WebhooksRead}

// projectWrites change a project: nobody has them while it is archived.
var projectWrites = []Permission{ProjectWrite, TargetsWrite, MembersWrite, KeysWrite, GitCredentialsWrite, VEXWrite, ContextWrite, PoliciesWrite, PoliciesTry, ExceptionsWrite, WebhooksWrite, ScansCreate, ScansManage}

// ProjectPermissions are the permissions that refer to a project. KeysRevoke is not among
// the writes: a leaked key must be revocable in an archived project too.
var ProjectPermissions = slices.Concat(projectReads, projectAdminReads, projectWrites, []Permission{KeysRevoke})

var globalGrants = map[GlobalRole][]Permission{
	SystemAdmin: slices.Concat(ServerPermissions, ProjectPermissions),
	// It judges the scans of every project, but does not change the projects.
	SecurityAdmin: slices.Concat([]Permission{GlobalPoliciesWrite, PoliciesTry, ExceptionsWrite}, projectReads),
	UserAdmin:     {UsersRead, UsersWrite},
	Auditor:       slices.Concat([]Permission{UsersRead, AuditRead}, projectReads, projectAdminReads),
}

var projectGrants = map[ProjectRole][]Permission{
	ProjectAdmin: ProjectPermissions,
	Scanner:      slices.Concat(projectReads, []Permission{ScansCreate}),
	Viewer:       projectReads,
}

// Kind of principal.
type Kind string

// Kinds.
const (
	KindUser   Kind = "user"
	KindAPIKey Kind = "api-key"
	KindSystem Kind = "system" // the server itself: it never calls the API
)

// Principal is an authenticated caller. The zero value has no permission.
type Principal struct {
	Kind Kind
	ID   string
	Name string
	// Global is the administrative role, always empty for an API key.
	Global GlobalRole
	// ByGroup are the administrative roles given by the groups of the user.
	ByGroup []GlobalRole
	// Projects maps the ID of each project to the role on it, the highest if there are several.
	Projects map[string]ProjectRole
}

// Has reports whether p has an administrative role, of its own or by a group.
func (p Principal) Has(r GlobalRole) bool {
	return p.Kind == KindUser && r != "" && (p.Global == r || slices.Contains(p.ByGroup, r))
}

// granted reports whether an administrative role gives the permission.
func (p Principal) granted(perm Permission) bool {
	for r, perms := range globalGrants {
		if p.Has(r) && slices.Contains(perms, perm) {
			return true
		}
	}
	return false
}

// Project is what the decision needs to know of a project.
type Project struct {
	ID       string
	Archived bool
}

// Can reports whether p has the permission. project is nil for the permissions on the
// server and required for those on a project.
func Can(p Principal, perm Permission, project *Project) bool {
	if slices.Contains(ServerPermissions, perm) {
		return project == nil && p.granted(perm)
	}
	if project == nil || project.ID == "" {
		return false
	}
	if project.Archived && slices.Contains(projectWrites, perm) {
		return false
	}
	if p.granted(perm) {
		return true
	}
	role := p.Projects[project.ID]
	if p.Kind == KindAPIKey && !role.ValidForKey() {
		return false
	}
	return slices.Contains(projectGrants[role], perm)
}

// Projects returns the projects on which p has a permission: all of them, or those listed. The
// caller must leave out the archived ones, which are not known here, if perm changes something.
func Projects(p Principal, perm Permission) (all bool, ids []string) {
	if p.granted(perm) && slices.Contains(ProjectPermissions, perm) {
		return true, nil
	}
	for id := range p.Projects {
		if Can(p, perm, &Project{ID: id}) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return false, ids
}

// CanManageUser reports whether p can disable, enable or reset a user having the given
// global role. A user-admin cannot touch who has one, otherwise a password reset would be
// a way to become system-admin.
func CanManageUser(p Principal, target GlobalRole) bool {
	return Can(p, UsersWrite, nil) && (p.Has(SystemAdmin) || target == "")
}
