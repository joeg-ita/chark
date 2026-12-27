package server

import (
	"net/http"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/pkg/api"
)

// table lists the routes of the API. The access of each one is also written, by hand, in
// the matrix of matrix_test.go.
func (s *Server) table() []route {
	const (
		v1      = api.Prefix
		user    = v1 + "/users/{user}"
		project = v1 + "/projects/{project}"
		member  = project + "/members/{user}"
		key     = project + "/keys/{key}"
	)
	page := []string{"limit", "cursor"}
	const created, empty = http.StatusCreated, http.StatusNoContent
	return []route{
		{method: "GET", path: "/healthz", access: accessPublic, summary: "The process is alive", out: api.Status{}, handle: s.healthz},
		{method: "GET", path: "/readyz", access: accessPublic, summary: "The server can work", out: api.Status{}, handle: s.readyz},
		{method: "GET", path: v1 + "/openapi.json", access: accessPublic, summary: "This document", out: map[string]any{}, handle: s.getOpenAPI},
		{method: "GET", path: v1 + "/version", access: accessPublic, summary: "Version of the server", out: api.Version{}, handle: s.version},

		{method: "POST", path: v1 + "/auth/login", access: accessPublic, summary: "Open a session", in: api.LoginRequest{}, out: api.LoginResponse{}, handle: s.login},
		{method: "POST", path: v1 + "/auth/logout", access: accessUser, summary: "End the session", status: empty, handle: s.logout},
		{method: "PUT", path: v1 + "/auth/password", access: accessUser, summary: "Change one's own password, ending every session", in: api.ChangePasswordRequest{}, status: empty, handle: s.changePassword},
		{method: "GET", path: v1 + "/me", access: accessAny, summary: "Identity and roles of the caller", out: api.Me{}, handle: s.me},
		{method: "GET", path: v1 + "/plugins", access: accessAny, summary: "Plugins of the server", out: api.PluginList{}, handle: s.plugins},

		{method: "GET", path: v1 + "/users", access: accessServer, perm: authz.UsersRead, summary: "List the users", query: page, out: api.UserList{}, handle: s.listUsers},
		{method: "POST", path: v1 + "/users", access: accessServer, perm: authz.UsersWrite, summary: "Create a user", in: api.CreateUserRequest{}, out: api.User{}, status: created, handle: s.createUser},
		{method: "GET", path: user, access: accessServer, perm: authz.UsersRead, summary: "Read a user", out: api.User{}, handle: s.getUser},
		{method: "PATCH", path: user, access: accessServer, perm: authz.UsersWrite, summary: "Enable or disable a user", in: api.UpdateUserRequest{}, out: api.User{}, handle: s.updateUser},
		{method: "PUT", path: user + "/password", access: accessServer, perm: authz.UsersWrite, summary: "Reset the password of a user", in: api.SetPasswordRequest{}, status: empty, handle: s.setPassword},
		{method: "PUT", path: user + "/role", access: accessServer, perm: authz.GlobalRoleWrite, summary: "Give an administrative role", in: api.SetGlobalRoleRequest{}, out: api.User{}, handle: s.setGlobalRole},
		{method: "DELETE", path: user + "/role", access: accessServer, perm: authz.GlobalRoleWrite, summary: "Remove the administrative role", out: api.User{}, handle: s.removeGlobalRole},

		{method: "GET", path: v1 + "/projects", access: accessAny, summary: "List the visible projects", query: page, out: api.ProjectList{}, handle: s.listProjects},
		{method: "POST", path: v1 + "/projects", access: accessServer, perm: authz.ProjectsManage, summary: "Create a project", in: api.CreateProjectRequest{}, out: api.Project{}, status: created, handle: s.createProject},
		{method: "GET", path: project, access: accessProject, perm: authz.ProjectRead, summary: "Read a project", out: api.Project{}, handle: s.getProject},
		{method: "PATCH", path: project, access: accessProject, perm: authz.ProjectWrite, summary: "Change name and settings", in: api.UpdateProjectRequest{}, out: api.Project{}, handle: s.updateProject},
		{method: "DELETE", path: project, access: accessServer, perm: authz.ProjectsManage, summary: "Delete a project and everything in it", status: empty, handle: s.deleteProject},
		{method: "POST", path: project + "/archive", access: accessServer, perm: authz.ProjectsManage, summary: "Make a project read-only", out: api.Project{}, handle: s.archive(true)},
		{method: "POST", path: project + "/unarchive", access: accessServer, perm: authz.ProjectsManage, summary: "Make a project writable again", out: api.Project{}, handle: s.archive(false)},

		{method: "GET", path: project + "/members", access: accessProject, perm: authz.MembersRead, summary: "List the members", out: api.MemberList{}, handle: s.listMembers},
		{method: "PUT", path: member, access: accessProject, perm: authz.MembersWrite, summary: "Add a member or change the role", in: api.SetMemberRequest{}, out: api.Member{}, handle: s.setMember},
		{method: "DELETE", path: member, access: accessProject, perm: authz.MembersWrite, summary: "Remove a member", status: empty, handle: s.removeMember},

		{method: "GET", path: project + "/keys", access: accessProject, perm: authz.KeysRead, summary: "List the API keys", out: api.APIKeyList{}, handle: s.listKeys},
		{method: "POST", path: project + "/keys", access: accessProject, perm: authz.KeysWrite, summary: "Issue an API key", in: api.CreateAPIKeyRequest{}, out: api.NewAPIKey{}, status: created, handle: s.createKey},
		{method: "POST", path: key + "/rotate", access: accessProject, perm: authz.KeysWrite, summary: "Replace an API key", in: api.RotateAPIKeyRequest{}, out: api.NewAPIKey{}, status: created, handle: s.rotateKey},
		{method: "DELETE", path: key, access: accessProject, perm: authz.KeysRevoke, summary: "Revoke an API key", status: empty, handle: s.revokeKey},

		{method: "GET", path: v1 + "/audit", access: accessServer, perm: authz.AuditRead, summary: "Audit events, the newest first", query: append(page, "project"), out: api.AuditList{}, handle: s.listAudit},
	}
}
