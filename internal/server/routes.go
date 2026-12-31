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
		v1         = api.Prefix
		user       = v1 + "/users/{user}"
		project    = v1 + "/projects/{project}"
		member     = project + "/members/{user}"
		groupPath  = v1 + "/groups/{group}"
		groupMem   = project + "/groups/{group}"
		key        = project + "/keys/{key}"
		cred       = project + "/git-credentials/{host}"
		vexDoc     = project + "/vex/{name}"
		cryptoDoc  = project + "/context/{name}"
		globalRule = v1 + "/policies/{name}"
		policyPath = project + "/policies/{name}"
		hook       = project + "/webhooks/{name}"
		target     = project + "/targets/{target}"
		scan       = project + "/scans/{scan}"
	)
	page := []string{"limit", "cursor"} // append copies it, because it is full
	const created, empty = http.StatusCreated, http.StatusNoContent
	return []route{
		{method: "GET", path: "/healthz", access: accessPublic, summary: "The process is alive", out: api.Status{}, handle: s.healthz},
		{method: "GET", path: "/readyz", access: accessPublic, summary: "The server can work", out: api.Status{}, handle: s.readyz},
		{method: "GET", path: v1 + "/openapi.json", access: accessPublic, summary: "This document", out: map[string]any{}, handle: s.getOpenAPI},
		{method: "GET", path: v1 + "/version", access: accessPublic, summary: "Version of the server", out: api.Version{}, handle: s.version},

		{method: "POST", path: v1 + "/auth/login", access: accessPublic, summary: "Open a session", in: api.LoginRequest{}, out: api.LoginResponse{}, handle: s.login},
		{method: "GET", path: v1 + "/auth/oidc", access: accessPublic, summary: "How to log in with the identity provider", out: api.OIDC{}, handle: s.oidc},
		{method: "POST", path: v1 + "/auth/oidc", access: accessPublic, summary: "Open a session with a code of the identity provider", in: api.OIDCLoginRequest{}, out: api.LoginResponse{}, handle: s.loginOIDC},
		{method: "POST", path: v1 + "/auth/logout", access: accessUser, summary: "End the session", status: empty, handle: s.logout},
		{method: "PUT", path: v1 + "/auth/password", access: accessUser, summary: "Change one's own password, ending every session", in: api.ChangePasswordRequest{}, status: empty, handle: s.changePassword},
		{method: "GET", path: v1 + "/me", access: accessAny, summary: "Identity and roles of the caller", out: api.Me{}, handle: s.me},
		{method: "GET", path: v1 + "/plugins", access: accessAny, summary: "Plugins of the server", out: api.PluginList{}, handle: s.plugins},

		{method: "GET", path: v1 + "/users", access: accessServer, perm: authz.UsersRead, summary: "List the users", query: page, out: api.UserList{}, handle: s.listUsers},
		{method: "POST", path: v1 + "/users", access: accessServer, perm: authz.UsersWrite, summary: "Create a user", in: api.CreateUserRequest{}, out: api.User{}, status: created, handle: s.createUser},
		{method: "GET", path: user, access: accessServer, perm: authz.UsersRead, summary: "Read a user", out: api.User{}, handle: s.getUser},
		{method: "PATCH", path: user, access: accessServer, perm: authz.UsersWrite, summary: "Enable or disable a user", in: api.UpdateUserRequest{}, out: api.User{}, handle: s.updateUser},
		{method: "PUT", path: user + "/password", access: accessServer, perm: authz.UsersWrite, summary: "Reset the password of a user", in: api.SetPasswordRequest{}, status: empty, handle: s.setPassword},
		{method: "PUT", path: user + "/oidc", access: accessServer, perm: authz.UsersWrite, summary: "Make a user log in with the identity provider, removing the password and any previous identity", out: api.User{}, handle: s.setOIDC},
		{method: "PUT", path: user + "/ldap", access: accessServer, perm: authz.UsersWrite, summary: "Make a user log in with the directory, removing the password and any previous identity", out: api.User{}, handle: s.setLDAP},
		{method: "PUT", path: user + "/role", access: accessServer, perm: authz.GlobalRoleWrite, summary: "Give an administrative role", in: api.SetGlobalRoleRequest{}, out: api.User{}, handle: s.setGlobalRole},
		{method: "DELETE", path: user + "/role", access: accessServer, perm: authz.GlobalRoleWrite, summary: "Remove the administrative role", out: api.User{}, handle: s.removeGlobalRole},

		{method: "GET", path: v1 + "/groups", access: accessServer, perm: authz.UsersRead, summary: "List the groups with an administrative role", out: api.GroupRoleList{}, handle: s.listGroupRoles},
		{method: "PUT", path: groupPath, access: accessServer, perm: authz.GlobalRoleWrite, summary: "Give an administrative role to a group, written oidc:NAME or ldap:NAME", in: api.SetGlobalRoleRequest{}, out: api.GroupRole{}, handle: s.setGroupRole},
		{method: "DELETE", path: groupPath, access: accessServer, perm: authz.GlobalRoleWrite, summary: "Remove the administrative role of a group", status: empty, handle: s.removeGroupRole},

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

		{method: "GET", path: project + "/groups", access: accessProject, perm: authz.MembersRead, summary: "List the groups with a role on the project", out: api.GroupMemberList{}, handle: s.listGroupMembers},
		{method: "PUT", path: groupMem, access: accessProject, perm: authz.MembersWrite, summary: "Give a role on the project to a group, written oidc:NAME or ldap:NAME", in: api.SetMemberRequest{}, out: api.GroupMember{}, handle: s.setGroupMember},
		{method: "DELETE", path: groupMem, access: accessProject, perm: authz.MembersWrite, summary: "Remove the role of a group on the project", status: empty, handle: s.removeGroupMember},

		{method: "GET", path: project + "/keys", access: accessProject, perm: authz.KeysRead, summary: "List the API keys", out: api.APIKeyList{}, handle: s.listKeys},
		{method: "POST", path: project + "/keys", access: accessProject, perm: authz.KeysWrite, summary: "Issue an API key", in: api.CreateAPIKeyRequest{}, out: api.NewAPIKey{}, status: created, handle: s.createKey},
		{method: "POST", path: key + "/rotate", access: accessProject, perm: authz.KeysWrite, summary: "Replace an API key", in: api.RotateAPIKeyRequest{}, out: api.NewAPIKey{}, status: created, handle: s.rotateKey},
		{method: "DELETE", path: key, access: accessProject, perm: authz.KeysRevoke, summary: "Revoke an API key", status: empty, handle: s.revokeKey},

		{method: "GET", path: project + "/git-credentials", access: accessProject, perm: authz.GitCredentialsRead, summary: "List the git credentials", out: api.GitCredentialList{}, handle: s.listGitCredentials},
		{method: "PUT", path: cred, access: accessProject, perm: authz.GitCredentialsWrite, summary: "Set the credential of a git host", in: api.SetGitCredentialRequest{}, out: api.GitCredential{}, handle: s.setGitCredential},
		{method: "DELETE", path: cred, access: accessProject, perm: authz.GitCredentialsWrite, summary: "Remove the credential of a git host", status: empty, handle: s.removeGitCredential},

		{method: "GET", path: project + "/vex", access: accessProject, perm: authz.VEXRead, summary: "List the VEX documents", out: api.VEXDocumentList{}, handle: s.listVEX},
		{method: "GET", path: vexDoc, access: accessProject, perm: authz.VEXRead, summary: "Read a VEX document, in the OpenVEX format", out: map[string]any{}, handle: s.getVEX},
		{method: "PUT", path: vexDoc, access: accessProject, perm: authz.VEXWrite, summary: "Add or replace a VEX document (OpenVEX 0.2.0); it applies to the scans that start later", in: map[string]any{}, out: api.VEXDocument{}, handle: s.setVEX},
		{method: "DELETE", path: vexDoc, access: accessProject, perm: authz.VEXWrite, summary: "Remove a VEX document", status: empty, handle: s.removeVEX},

		{method: "GET", path: project + "/context", access: accessProject, perm: authz.ContextRead, summary: "List the documents with what the project declares about its cryptography", out: api.CryptoContextList{}, handle: s.listContexts},
		{method: "GET", path: cryptoDoc, access: accessProject, perm: authz.ContextRead, summary: "Read a document about the cryptography", out: api.CryptoContext{}, handle: s.getContext},
		{method: "PUT", path: cryptoDoc, access: accessProject, perm: authz.ContextWrite, summary: "Add or replace a document about the cryptography: what it is for, for how long the data must stay secret, who can reach it. It counts at once, also for the scans already made", in: api.CryptoContext{}, out: api.CryptoContextInfo{}, handle: s.setContext},
		{method: "DELETE", path: cryptoDoc, access: accessProject, perm: authz.ContextWrite, summary: "Remove a document about the cryptography", status: empty, handle: s.removeContext},

		{method: "GET", path: v1 + "/policies", access: accessAny, summary: "List the policies of the server, that every project must respect", out: api.PolicyList{}, handle: s.listGlobalPolicies},
		{method: "PUT", path: globalRule, access: accessServer, perm: authz.GlobalPoliciesWrite, summary: "Add or replace a policy of the server, in Rego", in: api.SetPolicyRequest{}, out: api.Policy{}, handle: s.setPolicy},
		{method: "DELETE", path: globalRule, access: accessServer, perm: authz.GlobalPoliciesWrite, summary: "Remove a policy of the server and its exceptions", status: empty, handle: s.removePolicy},

		{method: "GET", path: project + "/policies", access: accessProject, perm: authz.PoliciesRead, summary: "List the policies, with those of the server", out: api.PolicyList{}, handle: s.listPolicies},
		{method: "PUT", path: policyPath, access: accessProject, perm: authz.PoliciesWrite, summary: "Add or replace a policy, in Rego", in: api.SetPolicyRequest{}, out: api.Policy{}, handle: s.setPolicy},
		{method: "DELETE", path: policyPath, access: accessProject, perm: authz.PoliciesWrite, summary: "Remove a policy and its exceptions", status: empty, handle: s.removePolicy},

		{method: "GET", path: project + "/exceptions", access: accessProject, perm: authz.ExceptionsRead, summary: "List the violations accepted until a day", out: api.ExceptionList{}, handle: s.listExceptions},
		{method: "POST", path: project + "/exceptions", access: accessProject, perm: authz.ExceptionsWrite, summary: "Accept a violation until a day; of a policy of the server only a security-admin can", in: api.CreateExceptionRequest{}, out: api.Exception{}, status: created, handle: s.createException},
		{method: "DELETE", path: project + "/exceptions/{exception}", access: accessProject, perm: authz.ExceptionsWrite, summary: "Remove an exception", status: empty, handle: s.removeException},

		{method: "GET", path: project + "/webhooks", access: accessProject, perm: authz.WebhooksRead, summary: "List the webhooks", out: api.WebhookList{}, handle: s.listWebhooks},
		{method: "PUT", path: hook, access: accessProject, perm: authz.WebhooksWrite, summary: "Add or change a webhook; the secret of the signature is only in the answer that creates it", in: api.SetWebhookRequest{}, out: api.Webhook{}, handle: s.setWebhook},
		{method: "DELETE", path: hook, access: accessProject, perm: authz.WebhooksWrite, summary: "Remove a webhook and its deliveries", status: empty, handle: s.removeWebhook},
		{method: "POST", path: hook + "/test", access: accessProject, perm: authz.WebhooksWrite, summary: "Send a trial message to a webhook", out: api.WebhookTest{}, handle: s.testWebhook},
		{method: "GET", path: hook + "/deliveries", access: accessProject, perm: authz.WebhooksRead, summary: "The last 50 messages of a webhook, the newest first", out: api.WebhookDeliveryList{}, handle: s.listDeliveries},

		{method: "GET", path: project + "/targets", access: accessProject, perm: authz.ProjectRead, summary: "List the repositories and artifacts of a project", query: page, out: api.TargetList{}, handle: s.listTargets},
		{method: "POST", path: project + "/targets", access: accessProject, perm: authz.TargetsWrite, summary: "Add a target to a project", in: api.CreateTargetRequest{}, out: api.Target{}, status: created, handle: s.createTarget},
		{method: "GET", path: target, access: accessProject, perm: authz.ProjectRead, summary: "Read a target and its last scan", out: api.Target{}, handle: s.getTarget},
		{method: "PATCH", path: target, access: accessProject, perm: authz.TargetsWrite, summary: "Change the name or the repository of a target", in: api.UpdateTargetRequest{}, out: api.Target{}, handle: s.updateTarget},
		{method: "DELETE", path: target, access: accessProject, perm: authz.TargetsWrite, summary: "Delete a target and its scans", status: empty, handle: s.deleteTarget},

		{method: "GET", path: project + "/scans", access: accessProject, perm: authz.ScansRead, summary: "List the scans, the newest first", query: []string{"limit", "cursor", "target"}, out: api.ScanList{}, handle: s.listScans},
		{method: "POST", path: project + "/scans", access: accessProject, perm: authz.ScansCreate, summary: "Scan a git repository or an upload", in: api.GitScanRequest{}, upload: api.UploadScanRequest{}, out: api.Scan{}, status: http.StatusAccepted, handle: s.createScan},
		{method: "GET", path: scan, access: accessProject, perm: authz.ScansRead, summary: "Read a scan", out: api.Scan{}, handle: s.getScan},
		{method: "POST", path: scan + "/cancel", access: accessProject, perm: authz.ScansCreate, summary: "Cancel a scan, one's own unless project-admin", out: api.Scan{}, handle: s.cancelScan},
		{method: "DELETE", path: scan, access: accessProject, perm: authz.ScansManage, summary: "Delete a finished scan", status: empty, handle: s.deleteScan},
		{method: "GET", path: scan + "/reports/{format}", access: accessProject, perm: authz.ScansRead, summary: "Download a report; the formats are in GET /plugins. profile is a list, separated by commas, of profiles for post-quantum cryptography", query: []string{"profile"}, report: true, handle: s.getReport},
		{method: "GET", path: scan + "/policy", access: accessProject, perm: authz.ScansRead, summary: "Apply the policies of the server and of the project to a scan", out: api.PolicyResult{}, handle: s.checkPolicies},
		{method: "POST", path: scan + "/policy", access: accessProject, perm: authz.PoliciesTry, summary: "Try a policy on a scan without saving it", in: api.TestPolicyRequest{}, out: api.PolicyResult{}, handle: s.testPolicy},
		{method: "POST", path: scan + "/simulate", access: accessProject, perm: authz.ScansRead, summary: "What would change with other versions of the components, given or suggested; nothing is saved", in: api.SimulationRequest{}, out: api.Simulation{}, handle: s.simulateScan},
		{method: "GET", path: scan + "/diff/{base}", access: accessProject, perm: authz.ScansRead, summary: "What changed since another scan of the project, the base", out: api.ScanDiff{}, handle: s.diffScans},

		{method: "GET", path: v1 + "/search/components", access: accessAny, summary: "Look for a component in the last result of every target that the caller can see. * is a wildcard in name; version is like 2.14.1, 2.14.* or >=2.0,<2.15", query: append(page, "name", "version", "ecosystem"), out: api.ComponentMatchList{}, handle: s.searchComponents},
		{method: "GET", path: v1 + "/search/crypto", access: accessAny, summary: "Look for the cryptography in use: by name (of an algorithm, a family, a certificate; * is a wildcard), type, what a quantum computer means for it, SHA-256 fingerprint of a certificate or a public key, or library that the code calls", query: append(page, "name", "type", "quantum", "fingerprint", "library"), out: api.CryptoMatchList{}, handle: s.searchCrypto},
		{method: "GET", path: v1 + "/search/vulnerabilities", access: accessAny, summary: "Look for a vulnerability, by one of its names, or for those at least of a severity or exploited", query: append(page, "id", "severity", "exploited"), out: api.VulnerabilityMatchList{}, handle: s.searchVulnerabilities},

		{method: "GET", path: v1 + "/trust", access: accessAny, summary: "Who trusts whom, in the last result of every target that the caller can see: the targets that share a key, the certificates that a key signed, and the order in which to replace them. fingerprint is the SHA-256 of a certificate or of a public key; all=true gives also what is of a single target and what is only for the tests", query: []string{"project", "fingerprint", "all"}, out: api.TrustMap{}, handle: s.trustMap},

		{method: "GET", path: v1 + "/audit", access: accessServer, perm: authz.AuditRead, summary: "Audit events, the newest first", query: append(page, "project"), out: api.AuditList{}, handle: s.listAudit},
	}
}
