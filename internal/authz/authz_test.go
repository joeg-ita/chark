package authz

import (
	"slices"
	"testing"
)

// The expected permissions are written out in full, not derived from the code.
func TestPermissionMatrix(t *testing.T) {
	user := func(g GlobalRole, r ProjectRole) Principal {
		p := Principal{Kind: KindUser, ID: "u", Global: g}
		if r != "" {
			p.Projects = map[string]ProjectRole{"p1": r}
		}
		return p
	}
	key := func(r ProjectRole) Principal {
		return Principal{Kind: KindAPIKey, ID: "k", Projects: map[string]ProjectRole{"p1": r}}
	}
	everyServer := []Permission{"users:read", "users:write", "users:role", "projects:manage", "audit:read", "global-policies:write"}
	everyProject := []Permission{"project:read", "project:write", "targets:write", "members:read", "members:write", "keys:read", "keys:write",
		"keys:revoke", "git-credentials:read", "git-credentials:write", "vex:read", "vex:write", "context:read", "context:write", "policies:read", "policies:write", "policies:try", "exceptions:read", "exceptions:write", "webhooks:read", "webhooks:write", "scans:read", "scans:create", "scans:manage"}
	readAll := []Permission{"project:read", "vex:read", "context:read", "policies:read", "exceptions:read", "scans:read", "members:read", "keys:read", "git-credentials:read", "webhooks:read"}
	view := []Permission{"project:read", "vex:read", "context:read", "policies:read", "exceptions:read", "scans:read"}
	scan := []Permission{"project:read", "vex:read", "context:read", "policies:read", "exceptions:read", "scans:read", "scans:create"}

	cases := []struct {
		name                          string
		p                             Principal
		server, own, archived, others []Permission
	}{
		{"anonymous", Principal{}, nil, nil, nil, nil},
		{"no role", user("", ""), nil, nil, nil, nil},
		{"system-admin", user(SystemAdmin, ""), everyServer, everyProject, append(slices.Clone(readAll), "keys:revoke"), everyProject},
		{"security-admin", user(SecurityAdmin, ""), []Permission{"global-policies:write"}, append(slices.Clone(view), "policies:try", "exceptions:write"), view, append(slices.Clone(view), "policies:try", "exceptions:write")},
		{"auditor by a group", Principal{Kind: KindUser, ByGroup: []GlobalRole{Auditor}}, []Permission{"users:read", "audit:read"}, readAll, readAll, readAll},
		{"two roles", Principal{Kind: KindUser, Global: UserAdmin, ByGroup: []GlobalRole{"root", SecurityAdmin}}, []Permission{"users:read", "users:write", "global-policies:write"},
			append(slices.Clone(view), "policies:try", "exceptions:write"), view, append(slices.Clone(view), "policies:try", "exceptions:write")},
		{"key with a role by a group", Principal{Kind: KindAPIKey, ByGroup: []GlobalRole{SystemAdmin}}, nil, nil, nil, nil},
		{"user-admin", user(UserAdmin, ""), []Permission{"users:read", "users:write"}, nil, nil, nil},
		{"auditor", user(Auditor, ""), []Permission{"users:read", "audit:read"}, readAll, readAll, readAll},
		{"auditor and scanner", user(Auditor, Scanner), []Permission{"users:read", "audit:read"}, append(slices.Clone(readAll), "scans:create"), readAll, readAll},
		{"project-admin", user("", ProjectAdmin), nil, everyProject, append(slices.Clone(readAll), "keys:revoke"), nil},
		{"scanner", user("", Scanner), nil, scan, view, nil},
		{"viewer", user("", Viewer), nil, view, view, nil},
		{"unknown roles", user("root", "owner"), nil, nil, nil, nil},
		{"scanner key", key(Scanner), nil, scan, view, nil},
		{"viewer key", key(Viewer), nil, view, view, nil},
		{"key with an admin role", key(ProjectAdmin), nil, nil, nil, nil},
		{"key with a global role", Principal{Kind: KindAPIKey, Global: SystemAdmin}, nil, nil, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			check := func(where string, project *Project, all, want []Permission) {
				for _, perm := range all {
					if got := Can(c.p, perm, project); got != slices.Contains(want, perm) {
						t.Errorf("%s on %s = %v", perm, where, got)
					}
				}
			}
			check("server", nil, everyServer, c.server)
			check("own project", &Project{ID: "p1"}, everyProject, c.own)
			check("archived project", &Project{ID: "p1", Archived: true}, everyProject, c.archived)
			check("another project", &Project{ID: "p2"}, everyProject, c.others)
			// Permission and project that do not go together, or an unknown permission.
			check("missing project", nil, everyProject, nil)
			check("empty project", &Project{}, everyProject, nil)
			check("a project", &Project{ID: "p1"}, everyServer, nil)
			check("anything", &Project{ID: "p1"}, []Permission{"", "nope"}, nil)
		})
	}
	if !slices.Equal(ServerPermissions, everyServer) || len(ProjectPermissions) != len(everyProject) {
		t.Error("a permission is missing from this test")
	}
}

func TestCanManageUser(t *testing.T) {
	cases := []struct {
		actor, target GlobalRole
		want          bool
	}{
		{SystemAdmin, "", true}, {SystemAdmin, SystemAdmin, true}, {SystemAdmin, UserAdmin, true},
		{UserAdmin, "", true}, {UserAdmin, SystemAdmin, false}, {UserAdmin, UserAdmin, false}, {UserAdmin, Auditor, false},
		{Auditor, "", false}, {"", "", false},
	}
	for _, c := range cases {
		if got := CanManageUser(Principal{Kind: KindUser, Global: c.actor}, c.target); got != c.want {
			t.Errorf("%q on %q = %v", c.actor, c.target, got)
		}
	}
}

func TestHighest(t *testing.T) {
	for _, c := range [][3]ProjectRole{{"", Viewer, Viewer}, {Scanner, Viewer, Scanner}, {Viewer, ProjectAdmin, ProjectAdmin}, {"", "owner", ""}} {
		if c[0].Highest(c[1]) != c[2] || c[1].Highest(c[0]) != c[2] {
			t.Errorf("%q", c)
		}
	}
	if !CanManageUser(Principal{Kind: KindUser, ByGroup: []GlobalRole{SystemAdmin}}, Auditor) {
		t.Error("a system-admin by a group cannot manage the users")
	}
}

func TestValidRoles(t *testing.T) {
	for r, want := range map[GlobalRole]bool{SystemAdmin: true, SecurityAdmin: true, UserAdmin: true, Auditor: true, "": false, "root": false} {
		if r.Valid() != want {
			t.Errorf("global role %q", r)
		}
	}
	for r, want := range map[ProjectRole][2]bool{ProjectAdmin: {true, false}, Scanner: {true, true}, Viewer: {true, true}, "": {}, "owner": {}} {
		if r.Valid() != want[0] || r.ValidForKey() != want[1] {
			t.Errorf("project role %q", r)
		}
	}
}

func TestProjects(t *testing.T) {
	member := map[string]ProjectRole{"b": Viewer, "a": ProjectAdmin}
	for name, c := range map[string]struct {
		p    Principal
		perm Permission
		all  bool
		ids  []string
	}{
		"system-admin":           {Principal{Kind: KindUser, Global: SystemAdmin}, ScansRead, true, nil},
		"auditor":                {Principal{Kind: KindUser, Global: Auditor}, ScansRead, true, nil},
		"auditor, to write":      {Principal{Kind: KindUser, Global: Auditor, Projects: member}, ProjectWrite, false, []string{"a"}},
		"user-admin":             {Principal{Kind: KindUser, Global: UserAdmin}, ScansRead, false, nil},
		"member":                 {Principal{Kind: KindUser, Projects: member}, ScansRead, false, []string{"a", "b"}},
		"key":                    {Principal{Kind: KindAPIKey, Projects: map[string]ProjectRole{"b": Viewer}}, ScansRead, false, []string{"b"}},
		"key with a global role": {Principal{Kind: KindAPIKey, Global: SystemAdmin}, ScansRead, false, nil},
		"nobody":                 {Principal{}, ScansRead, false, nil},
		"not of a project":       {Principal{Kind: KindUser, Global: SystemAdmin}, AuditRead, false, nil},
	} {
		if all, ids := Projects(c.p, c.perm); all != c.all || !slices.Equal(ids, c.ids) {
			t.Errorf("%s: %v, %v", name, all, ids)
		}
	}
}
