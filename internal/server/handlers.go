package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"slices"
	"strconv"
	"time"

	"github.com/joeg-ita/chark/internal/authn"
	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/api"
)

// defaultGrace is how long a rotated key keeps working if the request does not say it.
const defaultGrace = 24 * time.Hour

func (s *Server) event(q *request, action, objectType, objectID string) store.AuditEvent {
	return store.AuditEvent{At: s.now(), ActorKind: string(q.principal.Kind), ActorID: q.principal.ID, ActorName: q.principal.Name,
		Action: action, ObjectType: objectType, ObjectID: objectID, ProjectID: q.project.ID, Outcome: store.OutcomeSuccess, RemoteAddr: q.remote}
}

// change runs fn in a transaction together with the audit event it returns: either both
// are saved or neither is.
func (s *Server) change(q *request, fn func(ctx context.Context, tx store.Store) (store.AuditEvent, error)) error {
	return s.Store.Tx(q.Context(), func(tx store.Store) error {
		ev, err := fn(q.Context(), tx)
		if err != nil {
			return err
		}
		return tx.AppendAudit(q.Context(), ev)
	})
}

// page reads limit and cursor.
func (q *request) page() (store.Page, error) {
	p := store.Page{Limit: 50}
	v := q.URL.Query()
	if l := v.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > store.MaxPage {
			return p, invalid("limit must be between 1 and %d", store.MaxPage)
		}
		p.Limit = n
	}
	b, err := base64.RawURLEncoding.DecodeString(v.Get("cursor"))
	if err != nil {
		return p, invalid("invalid cursor")
	}
	p.After = string(b)
	return p, nil
}

// pageBefore is page for the lists from the newest, whose cursor is a number (0 = the start).
func (q *request) pageBefore() (p store.Page, before int64, err error) {
	if p, err = q.page(); err != nil || p.After == "" {
		return p, 0, err
	}
	if before, err = strconv.ParseInt(p.After, 10, 64); err != nil || before < 1 {
		return p, 0, invalid("invalid cursor")
	}
	return p, before, nil
}

// next returns the cursor of the page after one of n items, "" if it was the last.
func next(p store.Page, n int, last func() string) string {
	if n < p.Limit {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(last()))
}

func convert[A, B any](in []A, fn func(A) B) []B {
	out := make([]B, 0, len(in)) // never null in JSON
	for _, v := range in {
		out = append(out, fn(v))
	}
	return out
}

func (s *Server) healthz(*request) (any, error) { return api.Status{Status: "ok"}, nil }

func (s *Server) readyz(q *request) (any, error) {
	ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
	defer cancel()
	if err := s.Ready(ctx); err != nil {
		s.Logger.Error("not ready", "request", q.id, "error", err)
		return nil, fail(http.StatusServiceUnavailable, api.CodeUnavailable, "")
	}
	return api.Status{Status: "ok"}, nil
}

func (s *Server) getOpenAPI(*request) (any, error) { return json.RawMessage(s.openAPI), nil }

func (s *Server) version(*request) (any, error) {
	return api.Version{Version: version.Version, Commit: version.Commit}, nil
}

func (s *Server) login(q *request) (any, error) {
	var in api.LoginRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	token, username, expires, err := s.Auth.Login(q.Context(), in.Username, in.Password, q.remote)
	if err != nil {
		return nil, err
	}
	return q.opened(username, token, expires, in.Cookie), nil
}

// opened answers a login.
func (q *request) opened(username, token string, expires time.Time, cookie bool) api.LoginResponse {
	if cookie {
		q.setSession(token, expires)
		token = ""
	}
	return api.LoginResponse{Username: username, Token: token, ExpiresAt: expires}
}

func (s *Server) oidc(q *request) (any, error) { return s.Auth.OIDC(q.Context()) }

func (s *Server) loginOIDC(q *request) (any, error) {
	var in api.OIDCLoginRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	token, username, expires, err := s.Auth.LoginOIDC(q.Context(), in, q.remote)
	if err != nil {
		return nil, err
	}
	return q.opened(username, token, expires, in.Cookie), nil
}

// setOIDC is also the way to accept a person whose identity at the provider has changed.
func (s *Server) setOIDC(q *request) (any, error) {
	if !s.Auth.HasOIDC() {
		return nil, authn.ErrNoOIDC
	}
	u, err := s.changeUser(q, "user.oidc", store.UserUpdate{Login: store.LoginOIDC}, nil)
	return toUser(u), err
}

func (s *Server) setLDAP(q *request) (any, error) {
	if !s.Auth.HasLDAP() {
		return nil, authn.ErrNoLDAP
	}
	u, err := s.changeUser(q, "user.ldap", store.UserUpdate{Login: store.LoginLDAP}, nil)
	return toUser(u), err
}

func (s *Server) logout(q *request) (any, error) {
	if _, err := q.Cookie(sessionCookie); err == nil {
		q.setSession("", time.Time{})
	}
	return nil, s.Auth.Logout(q.Context(), q.token)
}

func (s *Server) changePassword(q *request) (any, error) {
	var in api.ChangePasswordRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	err := s.Auth.ChangePassword(q.Context(), q.principal, in.Current, in.New, q.remote)
	if errors.Is(err, authn.ErrUnauthenticated) { // the session is valid: not a 401
		err = invalid("the current password is wrong")
	}
	return nil, err
}

func (s *Server) me(q *request) (any, error) {
	p := q.principal
	out := api.Me{Kind: string(p.Kind), ID: p.ID, Name: p.Name, GlobalRole: string(p.Global), Projects: []api.ProjectRole{}}
	for _, r := range p.ByGroup {
		out.GroupRoles = append(out.GroupRoles, string(r))
	}
	if p.Kind == authz.KindUser {
		var err error
		if out.Groups, err = s.Store.Groups(q.Context(), p.ID); err != nil {
			return nil, err
		}
	}
	for id, role := range p.Projects {
		pr, err := s.Store.Project(q.Context(), id)
		if err != nil {
			return nil, err
		}
		out.Projects = append(out.Projects, api.ProjectRole{Project: pr.Slug, Role: string(role)})
	}
	slices.SortFunc(out.Projects, func(a, b api.ProjectRole) int {
		if a.Project < b.Project {
			return -1
		}
		return 1
	})
	return out, nil
}

func (s *Server) plugins(*request) (any, error) { return api.PluginList{Items: s.Plugins}, nil }

func toUser(u store.User) api.User {
	return api.User{ID: u.ID, Username: u.Username, Login: string(u.Login), GlobalRole: string(u.GlobalRole), CreatedAt: u.CreatedAt, DisabledAt: u.DisabledAt}
}

func (s *Server) listUsers(q *request) (any, error) {
	p, err := q.page()
	if err != nil {
		return nil, err
	}
	us, err := s.Store.ListUsers(q.Context(), p)
	if err != nil {
		return nil, err
	}
	return api.UserList{Items: convert(us, toUser), NextCursor: next(p, len(us), func() string { return us[len(us)-1].Username })}, nil
}

func (s *Server) createUser(q *request) (any, error) {
	var in api.CreateUserRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	role := authz.GlobalRole(in.GlobalRole)
	if role != "" && !role.Valid() {
		return nil, invalid("unknown global role %q", role)
	}
	if role != "" && !authz.Can(q.principal, authz.GlobalRoleWrite, nil) {
		return nil, fail(http.StatusForbidden, api.CodeForbidden, "only a system-admin can give a global role")
	}
	var hash string
	var err error
	login := store.LoginPassword
	switch {
	case in.OIDC && in.LDAP:
		err = invalid("a user logs in in one way: oidc or ldap")
	case !in.OIDC && !in.LDAP:
		hash, err = s.Auth.HashPassword(in.Password)
	case in.Password != "":
		err = invalid("a user of the identity provider or of the directory has no password here")
	case in.OIDC:
		login = store.LoginOIDC
		if !s.Auth.HasOIDC() {
			err = authn.ErrNoOIDC
		}
	default:
		login = store.LoginLDAP
		if !s.Auth.HasLDAP() {
			err = authn.ErrNoLDAP
		}
	}
	if err != nil {
		return nil, err
	}
	var u store.User
	err = s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		var err error
		u, err = tx.CreateUser(ctx, store.User{Username: authn.NormalizeUsername(in.Username), Login: login, PasswordHash: hash, GlobalRole: role, CreatedAt: s.now()})
		ev := s.event(q, "user.create", "user", u.ID)
		ev.Details = map[string]string{"username": u.Username, "role": string(role)}
		return ev, err
	})
	return toUser(u), err
}

func (s *Server) getUser(q *request) (any, error) {
	u, err := s.Store.UserByName(q.Context(), q.PathValue("user"))
	return toUser(u), err
}

// changeUser updates the user in the path. Who is not a system-admin can only change users
// without a global role; the store checks it in the same transaction.
func (s *Server) changeUser(q *request, action string, up store.UserUpdate, details map[string]string) (store.User, error) {
	up.OnlyWithoutRole = !authz.CanManageUser(q.principal, authz.SystemAdmin)
	var u store.User
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		target, err := tx.UserByName(ctx, q.PathValue("user"))
		if err != nil {
			return store.AuditEvent{}, err
		}
		u, err = tx.UpdateUser(ctx, target.ID, up, s.now())
		ev := s.event(q, action, "user", target.ID)
		ev.Details = map[string]string{"username": target.Username}
		for k, v := range details {
			ev.Details[k] = v
		}
		return ev, err
	})
	return u, err
}

func (s *Server) updateUser(q *request) (any, error) {
	var in api.UpdateUserRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	if in.Disabled == nil {
		return nil, invalid("disabled is required")
	}
	action := "user.enable"
	if *in.Disabled {
		action = "user.disable"
	}
	u, err := s.changeUser(q, action, store.UserUpdate{Disabled: in.Disabled}, nil)
	return toUser(u), err
}

func (s *Server) setPassword(q *request) (any, error) {
	var in api.SetPasswordRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	hash, err := s.Auth.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	_, err = s.changeUser(q, "user.password", store.UserUpdate{PasswordHash: &hash}, nil)
	return nil, err
}

func (s *Server) setGlobalRole(q *request) (any, error) {
	var in api.SetGlobalRoleRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	role := authz.GlobalRole(in.Role)
	if !role.Valid() {
		return nil, invalid("unknown global role %q", role)
	}
	u, err := s.changeUser(q, "user.role", store.UserUpdate{GlobalRole: &role}, map[string]string{"role": in.Role})
	return toUser(u), err
}

func (s *Server) removeGlobalRole(q *request) (any, error) {
	var none authz.GlobalRole
	u, err := s.changeUser(q, "user.role", store.UserUpdate{GlobalRole: &none}, map[string]string{"role": ""})
	return toUser(u), err
}

func toProject(p store.Project) (api.Project, error) {
	out := api.Project{ID: p.ID, Slug: p.Slug, Name: p.Name, CreatedAt: p.CreatedAt, ArchivedAt: p.ArchivedAt}
	return out, json.Unmarshal(p.Settings, &out.Settings)
}

func (s *Server) listProjects(q *request) (any, error) {
	pg, err := q.page()
	if err != nil {
		return nil, err
	}
	var ps []store.Project
	all, ids := authz.Projects(q.principal, authz.ProjectRead)
	if ps, err = s.Store.ListProjects(q.Context(), all, ids, pg); err != nil {
		return nil, err
	}
	out := api.ProjectList{Items: []api.Project{}, NextCursor: next(pg, len(ps), func() string { return ps[len(ps)-1].Slug })}
	for _, p := range ps {
		v, err := toProject(p)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

func (s *Server) createProject(q *request) (any, error) {
	var in api.CreateProjectRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	var p store.Project
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		var err error
		if p, err = tx.CreateProject(ctx, store.Project{Slug: in.Slug, Name: in.Name, CreatedAt: s.now()}); err != nil {
			return store.AuditEvent{}, err
		}
		if in.Admin != "" {
			u, err := userByName(ctx, tx, in.Admin)
			if err != nil {
				return store.AuditEvent{}, err
			}
			if err := tx.SetMember(ctx, p.ID, u.ID, authz.ProjectAdmin); err != nil {
				return store.AuditEvent{}, err
			}
		}
		return s.projectEvent(q, "project.create", p, map[string]string{"admin": in.Admin}), nil
	})
	if err != nil {
		return nil, err
	}
	return toProject(p)
}

func userByName(ctx context.Context, st store.Store, name string) (store.User, error) {
	u, err := st.UserByName(ctx, name)
	if ae := toAPIError(err); err != nil && ae != nil && ae.status == http.StatusNotFound {
		return u, fail(http.StatusNotFound, api.CodeNotFound, "no such user")
	}
	return u, err
}

func (s *Server) projectEvent(q *request, action string, p store.Project, details map[string]string) store.AuditEvent {
	ev := s.event(q, action, "project", p.ID)
	ev.ProjectID = p.ID
	ev.Details = map[string]string{"slug": p.Slug}
	for k, v := range details {
		if v != "" {
			ev.Details[k] = v
		}
	}
	return ev
}

func (s *Server) getProject(q *request) (any, error) { return toProject(q.project) }

func (s *Server) updateProject(q *request) (any, error) {
	var in api.UpdateProjectRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	up := store.ProjectUpdate{Name: in.Name}
	if in.Settings != nil {
		if err := s.checkSettings(*in.Settings); err != nil {
			return nil, err
		}
		b, err := json.Marshal(in.Settings)
		if err != nil {
			return nil, err
		}
		up.Settings = b
	}
	var p store.Project
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		var err error
		p, err = tx.UpdateProject(ctx, q.project.ID, up, s.now())
		return s.projectEvent(q, "project.update", p, nil), err
	})
	if err != nil {
		return nil, err
	}
	return toProject(p)
}

// maxRetentionDays is about a hundred years.
const maxRetentionDays = 36500

func (s *Server) checkSettings(in api.ProjectSettings) error {
	for _, n := range in.DisabledPlugins {
		if !slices.ContainsFunc(s.Plugins, func(p api.Plugin) bool { return p.Name == n }) {
			return invalid("unknown plugin %q", n)
		}
	}
	for _, e := range in.Exclude {
		if _, err := path.Match(e, ""); err != nil || e == "" {
			return invalid("invalid exclude pattern %q", e)
		}
	}
	if d := in.MaxDepth; d != nil && (*d < 0 || *d > s.MaxDepth) {
		return invalid("maxDepth must be between 0 and %d", s.MaxDepth)
	}
	if in.RetentionDays < 0 || in.RetentionDays > maxRetentionDays {
		return invalid("retentionDays must be between 0 and %d", maxRetentionDays)
	}
	return nil
}

func (s *Server) deleteProject(q *request) (any, error) {
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		p, err := tx.ProjectBySlug(ctx, q.PathValue("project"))
		if err != nil {
			return store.AuditEvent{}, err
		}
		return s.projectEvent(q, "project.delete", p, nil), tx.DeleteProject(ctx, p.ID)
	})
}

func (s *Server) archive(archived bool) func(*request) (any, error) {
	action := "project.unarchive"
	if archived {
		action = "project.archive"
	}
	return func(q *request) (any, error) {
		var p store.Project
		err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
			var err error
			if p, err = tx.ProjectBySlug(ctx, q.PathValue("project")); err != nil {
				return store.AuditEvent{}, err
			}
			p, err = tx.UpdateProject(ctx, p.ID, store.ProjectUpdate{Archived: &archived}, s.now())
			return s.projectEvent(q, action, p, nil), err
		})
		if err != nil {
			return nil, err
		}
		return toProject(p)
	}
}

func (s *Server) listMembers(q *request) (any, error) {
	ms, err := s.Store.ListMembers(q.Context(), q.project.ID)
	return api.MemberList{Items: convert(ms, func(m store.Member) api.Member {
		return api.Member{UserID: m.UserID, Username: m.Username, Role: string(m.Role)}
	})}, err
}

func (s *Server) setMember(q *request) (any, error) {
	var in api.SetMemberRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	role := authz.ProjectRole(in.Role)
	if !role.Valid() {
		return nil, invalid("unknown project role %q", role)
	}
	var u store.User
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		var err error
		if u, err = userByName(ctx, tx, q.PathValue("user")); err != nil {
			return store.AuditEvent{}, err
		}
		ev := s.event(q, "member.set", "user", u.ID)
		ev.Details = map[string]string{"username": u.Username, "role": in.Role}
		return ev, tx.SetMember(ctx, q.project.ID, u.ID, role)
	})
	return api.Member{UserID: u.ID, Username: u.Username, Role: in.Role}, err
}

func (s *Server) removeMember(q *request) (any, error) {
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		u, err := userByName(ctx, tx, q.PathValue("user"))
		if err != nil {
			return store.AuditEvent{}, err
		}
		ev := s.event(q, "member.remove", "user", u.ID)
		ev.Details = map[string]string{"username": u.Username}
		return ev, tx.RemoveMember(ctx, q.project.ID, u.ID)
	})
}

func toKey(k store.APIKey) api.APIKey {
	return api.APIKey{ID: k.ID, Name: k.Name, Role: string(k.Role), CreatedBy: k.CreatedByName, CreatedAt: k.CreatedAt,
		ExpiresAt: k.ExpiresAt, RevokedAt: k.RevokedAt, LastUsedAt: k.LastUsedAt}
}

func (s *Server) listKeys(q *request) (any, error) {
	ks, err := s.Store.ListAPIKeys(q.Context(), q.project.ID)
	return api.APIKeyList{Items: convert(ks, toKey)}, err
}

// seconds converts a duration of a request; the limit avoids an overflow, the real maximum
// is checked by authn.
func seconds(n int64) (time.Duration, error) {
	const century = 100 * 365 * 24 * 3600
	if n < 0 || n > century {
		return 0, authn.ErrInvalidTTL
	}
	return time.Duration(n) * time.Second, nil
}

func (s *Server) createKey(q *request) (any, error) {
	var in api.CreateAPIKeyRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	ttl, err := seconds(in.TTLSeconds)
	if err != nil {
		return nil, err
	}
	return s.issue(q, "key.create", nil, func(ctx context.Context, tx store.Store) (string, store.APIKey, error) {
		return s.Auth.CreateKey(ctx, tx, q.project.ID, in.Name, authz.ProjectRole(in.Role), ttl, q.principal.ID)
	})
}

func (s *Server) rotateKey(q *request) (any, error) {
	var in api.RotateAPIKeyRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	ttl, err := seconds(in.TTLSeconds)
	if err != nil {
		return nil, err
	}
	grace := defaultGrace
	if in.GraceSeconds != nil {
		if grace, err = seconds(*in.GraceSeconds); err != nil {
			return nil, err
		}
	}
	old := q.PathValue("key")
	return s.issue(q, "key.rotate", map[string]string{"replaces": old}, func(ctx context.Context, tx store.Store) (string, store.APIKey, error) {
		return s.Auth.RotateKey(ctx, tx, q.project.ID, old, grace, ttl, q.principal.ID)
	})
}

func (s *Server) issue(q *request, action string, details map[string]string, fn func(context.Context, store.Store) (string, store.APIKey, error)) (any, error) {
	var out api.NewAPIKey
	err := s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		token, k, err := fn(ctx, tx)
		if err != nil {
			return store.AuditEvent{}, err
		}
		k.CreatedByName = q.principal.Name
		out = api.NewAPIKey{Token: token, Key: toKey(k)}
		ev := s.event(q, action, "api-key", k.ID)
		ev.Details = map[string]string{"name": k.Name, "role": string(k.Role)}
		for k, v := range details {
			ev.Details[k] = v
		}
		return ev, nil
	})
	if err != nil {
		return nil, err // never the token of a key that was not saved
	}
	return out, nil
}

func (s *Server) revokeKey(q *request) (any, error) {
	id := q.PathValue("key")
	return nil, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		return s.event(q, "key.revoke", "api-key", id), tx.RevokeAPIKey(ctx, q.project.ID, id, s.now())
	})
}

func (s *Server) listAudit(q *request) (any, error) {
	p, before, err := q.pageBefore()
	if err != nil {
		return nil, err
	}
	project := ""
	if slug := q.URL.Query().Get("project"); slug != "" {
		pr, err := s.Store.ProjectBySlug(q.Context(), slug)
		if err != nil {
			return nil, err
		}
		project = pr.ID
	}
	es, err := s.Store.ListAudit(q.Context(), project, before, p.Limit)
	if err != nil {
		return nil, err
	}
	return api.AuditList{
		Items: convert(es, func(e store.AuditEvent) api.AuditEvent {
			return api.AuditEvent{ID: e.ID, At: e.At, ActorKind: e.ActorKind, ActorID: e.ActorID, ActorName: e.ActorName, Action: e.Action,
				ObjectType: e.ObjectType, ObjectID: e.ObjectID, ProjectID: e.ProjectID, Outcome: e.Outcome, RemoteAddr: e.RemoteAddr, Details: e.Details}
		}),
		NextCursor: next(p, len(es), func() string { return strconv.FormatInt(es[len(es)-1].ID, 10) }),
	}, nil
}
