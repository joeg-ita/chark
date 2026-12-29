package cli

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/prompt"
	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/api"
)

// listCmd is a list that can be long.
type listCmd struct {
	run   func(limit int) error
	Limit int `short:"n" long:"limit" default:"50" description:"how many to show, 0 for all"`
}

// Execute implements flags.Commander.
func (l *listCmd) Execute([]string) error { return l.run(l.Limit) }

// pages collects the items of a paginated list, up to limit (0 = all).
func pages[L, T any](c *CLI, cl *client.Client, path string, query url.Values, limit int, get func(L) ([]T, string)) ([]T, error) {
	items := []T{}
	for cursor := ""; ; {
		q := url.Values{"limit": {"200"}}
		for k, v := range query {
			q[k] = v
		}
		if left := limit - len(items); limit > 0 && left < 200 {
			q.Set("limit", strconv.Itoa(left))
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page L
		if err := cl.Do(c.ctx, "GET", path+"?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		some, next := get(page)
		items = append(items, some...)
		if next == "" || limit > 0 && len(items) >= limit {
			return items, nil
		}
		cursor = next
	}
}

// done tells what was done, unless the output is JSON.
func (c *CLI) done(err error, format string, args ...any) error {
	if err == nil && !c.global.JSON {
		fmt.Fprintf(c.Stdout, format+"\n", args...)
	}
	return err
}

func scanRow(s api.Scan) []string {
	what := s.Name
	if s.Image != nil {
		what = s.Image.Ref
	}
	if s.Git != nil {
		what = s.Git.URL
		if s.Git.Ref != "" {
			what += "@" + s.Git.Ref
		}
	}
	return []string{s.ID, s.Status, when(&s.CreatedAt), s.CreatedBy.Name, s.Target, what}
}

type scansListCmd struct {
	cli    *CLI
	Limit  int    `short:"n" long:"limit" default:"50" description:"how many to show, 0 for all"`
	Target string `short:"t" long:"target" value-name:"SLUG" description:"only those of a target"`
}

// Execute implements flags.Commander.
func (l *scansListCmd) Execute([]string) error {
	c := l.cli
	query := url.Values{}
	if l.Target != "" {
		query.Set("target", l.Target)
	}
	cl, cfg, err := c.connect()
	if err != nil {
		return err
	}
	p, err := c.project(cl, cfg)
	if err != nil {
		return err
	}
	items, err := pages(c, cl, client.Path("projects", p, "scans"), query, l.Limit, func(l api.ScanList) ([]api.Scan, string) { return l.Items, l.NextCursor })
	if err != nil {
		return err
	}
	return c.show(items, []string{"ID", "STATUS", "CREATED", "BY", "TARGET", "SCANNED"}, rows(items, scanRow))
}

func rows[T any](items []T, row func(T) []string) [][]string {
	out := make([][]string, 0, len(items))
	for _, i := range items {
		out = append(out, row(i))
	}
	return out
}

func (c *CLI) scansShow(id string) error {
	var s api.Scan
	if err := c.callProject("GET", nil, &s, "scans", id); err != nil {
		return err
	}
	r := [][]string{{"id", s.ID}, {"status", s.Status}, {"target", s.Target}, {"name", s.Name}, {"kind", s.Kind}, {"by", s.CreatedBy.Name}, {"created", when(&s.CreatedAt)},
		{"started", when(s.StartedAt)}, {"finished", when(s.FinishedAt)}}
	if s.Image != nil {
		r = append(r, []string{"image", s.Image.Ref}, []string{"digest", s.Image.Digest})
	}
	if s.Git != nil {
		r = append(r, []string{"url", s.Git.URL}, []string{"ref", s.Git.Ref}, []string{"commit", s.Git.Commit})
	} else {
		r = append(r, []string{"sha256", s.SHA256}, []string{"size", strconv.FormatInt(s.Size, 10)})
	}
	if s.Error != "" {
		r = append(r, []string{"error", s.Error})
	}
	if s.RecheckOf != "" {
		r = append(r, []string{"recheck of", s.RecheckOf})
	}
	if s.CheckedAt != nil {
		r = append(r, []string{"checked", when(s.CheckedAt)})
	}
	if v := s.Vulnerabilities; v != nil {
		r = append(r, []string{"vulnerabilities", fmt.Sprintf("%d critical, %d high, %d medium, %d low, %d unknown; %d known to be exploited", v.Critical, v.High, v.Medium, v.Low, v.Unknown, v.Exploited)})
		if v.NotAffected > 0 {
			r = append(r, []string{"not affected by", strconv.Itoa(v.NotAffected) + " more"})
		}
		if len(v.Unchecked) > 0 {
			r = append(r, []string{"not checked", strings.Join(v.Unchecked, ", ")})
		}
		switch {
		case v.UncheckedComponents > 0:
			r = append(r, []string{"not checked", strconv.Itoa(v.UncheckedComponents) + " components without an exact name or version"})
		case v.NoneChecked:
			r = append(r, []string{"not checked", "no component to compare was found"})
		}
	}
	return c.show(s, nil, r)
}

func (c *CLI) scansCancel(id string) error {
	return c.done(c.callProject("POST", nil, nil, "scans", id, "cancel"), "scan %s canceled", id)
}

func (c *CLI) scansDelete(id string) error {
	return c.done(c.callProject("DELETE", nil, nil, "scans", id), "scan %s deleted", id)
}

func projectRow(p api.Project) []string {
	state := "active"
	if p.ArchivedAt != nil {
		state = "archived"
	}
	return []string{p.Slug, p.Name, state, when(&p.CreatedAt)}
}

func (c *CLI) projectList() error {
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	items, err := pages(c, cl, client.Path("projects"), nil, 0, func(l api.ProjectList) ([]api.Project, string) { return l.Items, l.NextCursor })
	if err != nil {
		return err
	}
	return c.show(items, []string{"PROJECT", "NAME", "STATE", "CREATED"}, rows(items, projectRow))
}

func (c *CLI) showProject(p api.Project) error {
	r := projectRow(p)
	depth := "server default"
	if p.Settings.MaxDepth != nil {
		depth = strconv.Itoa(*p.Settings.MaxDepth)
	}
	retention := "forever"
	if d := p.Settings.RetentionDays; d > 0 {
		retention = strconv.Itoa(d) + " days"
	}
	return c.show(p, nil, [][]string{{"project", r[0]}, {"name", r[1]}, {"state", r[2]}, {"created", r[3]}, {"exclude", strings.Join(p.Settings.Exclude, ", ")},
		{"disabled plugins", strings.Join(p.Settings.DisabledPlugins, ", ")}, {"max depth", depth}, {"scans kept", retention}})
}

func (c *CLI) projectShow(slug string) error {
	var p api.Project
	if err := c.call("GET", client.Path("projects", slug), nil, &p); err != nil {
		return err
	}
	return c.showProject(p)
}

type projectCreateCmd struct {
	cli   *CLI
	Name  string `long:"name" description:"name to show (default: the slug)"`
	Admin string `long:"admin" value-name:"USERNAME" description:"first project-admin"`
	Args  struct {
		Slug string `positional-arg-name:"slug" description:"lower-case letters, digits and dashes; it cannot be changed" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (p *projectCreateCmd) Execute([]string) error {
	if p.Name == "" {
		p.Name = p.Args.Slug
	}
	var out api.Project
	if err := p.cli.call("POST", client.Path("projects"), api.CreateProjectRequest{Slug: p.Args.Slug, Name: p.Name, Admin: p.Admin}, &out); err != nil {
		return err
	}
	return p.cli.showProject(out)
}

type projectUpdateCmd struct {
	cli       *CLI
	Name      *string  `long:"name" description:"new name"`
	Exclude   []string `long:"exclude" value-name:"GLOB" description:"paths not to scan (repeatable, replaces the list)"`
	Disable   []string `long:"disable-plugin" value-name:"PLUGIN" description:"plugins not to use (repeatable, replaces the list)"`
	MaxDepth  *int     `long:"max-depth" value-name:"N" description:"maximum nesting of archives, -1 for the default of the server"`
	Retention *int     `long:"retention-days" value-name:"N" description:"delete the scans N days after their end, 0 for never"`
	Args      struct {
		Slug string `positional-arg-name:"slug" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (u *projectUpdateCmd) Execute([]string) error {
	c := u.cli
	path := client.Path("projects", u.Args.Slug)
	in := api.UpdateProjectRequest{Name: u.Name}
	if u.Exclude != nil || u.Disable != nil || u.MaxDepth != nil || u.Retention != nil {
		// The API replaces the settings as a whole.
		var p api.Project
		if err := c.call("GET", path, nil, &p); err != nil {
			return err
		}
		s := p.Settings
		if u.Exclude != nil {
			s.Exclude = notEmpty(u.Exclude)
		}
		if u.Disable != nil {
			s.DisabledPlugins = notEmpty(u.Disable)
		}
		if u.MaxDepth != nil {
			if s.MaxDepth = u.MaxDepth; *u.MaxDepth == -1 {
				s.MaxDepth = nil
			}
		}
		if u.Retention != nil {
			s.RetentionDays = *u.Retention
		}
		in.Settings = &s
	}
	if in.Name == nil && in.Settings == nil {
		return errors.New("nothing to change")
	}
	var out api.Project
	if err := c.call("PATCH", path, in, &out); err != nil {
		return err
	}
	return c.showProject(out)
}

func notEmpty(in []string) (out []string) {
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (c *CLI) projectArchive(action string) func(string) error {
	return func(slug string) error {
		return c.done(c.call("POST", client.Path("projects", slug, action), nil, nil), "project %s %sd", slug, action)
	}
}

type projectDeleteCmd struct {
	cli  *CLI
	Yes  bool `long:"yes" description:"confirm: the scans and the keys of the project are lost"`
	Args struct {
		Slug string `positional-arg-name:"slug" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (d *projectDeleteCmd) Execute([]string) error {
	if !d.Yes {
		return errors.New("this deletes the scans, keys and credentials of the project: confirm with --yes, or use chark project archive")
	}
	return d.cli.done(d.cli.call("DELETE", client.Path("projects", d.Args.Slug), nil, nil), "project %s deleted", d.Args.Slug)
}

func targetRow(t api.Target) []string {
	repo, last, at := "", "never", ""
	if t.Repository != nil {
		repo = t.Repository.URL
		if t.Repository.Ref != "" {
			repo += "@" + t.Repository.Ref
		}
	}
	if t.LastScan != nil {
		last, at = t.LastScan.Status, when(&t.LastScan.CreatedAt)
	}
	return []string{t.Slug, t.Name, repo, last, at}
}

func (c *CLI) targetList() error {
	cl, cfg, err := c.connect()
	if err != nil {
		return err
	}
	p, err := c.project(cl, cfg)
	if err != nil {
		return err
	}
	items, err := pages(c, cl, client.Path("projects", p, "targets"), nil, 0, func(l api.TargetList) ([]api.Target, string) { return l.Items, l.NextCursor })
	if err != nil {
		return err
	}
	return c.show(items, []string{"TARGET", "NAME", "REPOSITORY", "LAST SCAN", "AT"}, rows(items, targetRow))
}

func (c *CLI) showTarget(t api.Target) error {
	r := targetRow(t)
	out := [][]string{{"target", r[0]}, {"name", r[1]}, {"repository", r[2]}, {"created", when(&t.CreatedAt)}, {"last scan", strings.TrimSpace(r[3] + " " + r[4])}}
	if t.LastScan != nil {
		out = append(out, []string{"last scan ID", t.LastScan.ID})
	}
	return c.show(t, nil, out)
}

func (c *CLI) targetShow(slug string) error {
	var t api.Target
	if err := c.callProject("GET", nil, &t, "targets", slug); err != nil {
		return err
	}
	return c.showTarget(t)
}

type targetCreateCmd struct {
	cli  *CLI
	Name string `long:"name" description:"name to show (default: the slug)"`
	Repo string `long:"repo" value-name:"URL" description:"https URL of its git repository"`
	Ref  string `long:"ref" value-name:"REF" description:"branch, tag or commit to scan (default: the main branch)"`
	Args struct {
		Slug string `positional-arg-name:"slug" description:"lower-case letters, digits and dashes; it cannot be changed" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (t *targetCreateCmd) Execute([]string) error {
	in := api.CreateTargetRequest{Slug: t.Args.Slug, Name: t.Name}
	if t.Repo != "" || t.Ref != "" {
		in.Repository = &api.GitRepo{URL: t.Repo, Ref: t.Ref}
	}
	var out api.Target
	if err := t.cli.callProject("POST", in, &out, "targets"); err != nil {
		return err
	}
	return t.cli.showTarget(out)
}

type targetUpdateCmd struct {
	cli  *CLI
	Name *string `long:"name" description:"new name"`
	Repo *string `long:"repo" value-name:"URL" description:"https URL of its git repository, empty to remove it"`
	Ref  *string `long:"ref" value-name:"REF" description:"branch, tag or commit to scan, empty for the main branch"`
	Args struct {
		Slug string `positional-arg-name:"slug" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (u *targetUpdateCmd) Execute([]string) error {
	c := u.cli
	in := api.UpdateTargetRequest{Name: u.Name}
	if u.Repo != nil || u.Ref != nil {
		// The API replaces the repository as a whole.
		var t api.Target
		if err := c.callProject("GET", nil, &t, "targets", u.Args.Slug); err != nil {
			return err
		}
		in.Repository = &api.GitRepo{}
		if t.Repository != nil {
			*in.Repository = *t.Repository
		}
		if u.Repo != nil {
			if in.Repository.URL = *u.Repo; *u.Repo == "" {
				in.Repository.Ref = ""
			}
		}
		if u.Ref != nil {
			in.Repository.Ref = *u.Ref
		}
	}
	if in.Name == nil && in.Repository == nil {
		return errors.New("nothing to change")
	}
	var out api.Target
	if err := c.callProject("PATCH", in, &out, "targets", u.Args.Slug); err != nil {
		return err
	}
	return c.showTarget(out)
}

type targetDeleteCmd struct {
	cli  *CLI
	Yes  bool `long:"yes" description:"confirm: the scans of the target are lost"`
	Args struct {
		Slug string `positional-arg-name:"slug" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (d *targetDeleteCmd) Execute([]string) error {
	if !d.Yes {
		return errors.New("this deletes the scans of the target too: confirm with --yes")
	}
	return d.cli.done(d.cli.callProject("DELETE", nil, nil, "targets", d.Args.Slug), "target %s deleted", d.Args.Slug)
}

func (c *CLI) memberList() error {
	var l api.MemberList
	if err := c.callProject("GET", nil, &l, "members"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"USERNAME", "ROLE"}, rows(l.Items, func(m api.Member) []string { return []string{m.Username, m.Role} }))
}

type memberSetCmd struct {
	cli  *CLI
	Args struct {
		Username string `positional-arg-name:"username"`
		Role     string `positional-arg-name:"role" description:"project-admin, scanner or viewer"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (m *memberSetCmd) Execute([]string) error {
	a := m.Args
	return m.cli.done(m.cli.callProject("PUT", api.SetMemberRequest{Role: a.Role}, nil, "members", a.Username), "%s is now %s", a.Username, a.Role)
}

func (c *CLI) memberGroups() error {
	var l api.GroupMemberList
	if err := c.callProject("GET", nil, &l, "groups"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"GROUP", "ROLE", "USERS"}, rows(l.Items, func(g api.GroupMember) []string { return []string{g.Group, g.Role, strconv.Itoa(g.Users)} }))
}

type memberSetGroupCmd struct {
	cli  *CLI
	Args struct {
		Group string `positional-arg-name:"group" description:"oidc:NAME or ldap:NAME"`
		Role  string `positional-arg-name:"role" description:"project-admin, scanner or viewer"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (m *memberSetGroupCmd) Execute([]string) error {
	a := m.Args
	return m.cli.done(m.cli.callProject("PUT", api.SetMemberRequest{Role: a.Role}, nil, "groups", a.Group), "the group %s is now %s", a.Group, a.Role)
}

func (c *CLI) memberRemoveGroup(name string) error {
	return c.done(c.callProject("DELETE", nil, nil, "groups", name), "the group %s has no role", name)
}

func (c *CLI) groupList() error {
	var l api.GroupRoleList
	if err := c.call("GET", client.Path("groups"), nil, &l); err != nil {
		return err
	}
	return c.show(l.Items, []string{"GROUP", "ROLE", "USERS"}, rows(l.Items, func(g api.GroupRole) []string { return []string{g.Group, g.Role, strconv.Itoa(g.Users)} }))
}

type groupSetRoleCmd struct {
	cli  *CLI
	Args struct {
		Group string `positional-arg-name:"group" description:"oidc:NAME or ldap:NAME"`
		Role  string `positional-arg-name:"role" description:"system-admin, security-admin, user-admin, auditor or none"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (g *groupSetRoleCmd) Execute([]string) error {
	c, a := g.cli, g.Args
	path := client.Path("groups", a.Group)
	if a.Role == "none" {
		return c.done(c.call("DELETE", path, nil, nil), "the group %s has no administrative role", a.Group)
	}
	return c.done(c.call("PUT", path, api.SetGlobalRoleRequest{Role: a.Role}, nil), "the group %s is now %s", a.Group, a.Role)
}

func (c *CLI) memberRemove(name string) error {
	return c.done(c.callProject("DELETE", nil, nil, "members", name), "%s is no longer a member", name)
}

func keyState(k api.APIKey) string {
	switch {
	case k.RevokedAt != nil:
		return "revoked"
	case time.Now().After(k.ExpiresAt):
		return "expired"
	}
	return "active"
}

func (c *CLI) keyList() error {
	var l api.APIKeyList
	if err := c.callProject("GET", nil, &l, "keys"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"ID", "NAME", "ROLE", "STATE", "EXPIRES", "LAST USED", "BY"}, rows(l.Items, func(k api.APIKey) []string {
		return []string{k.ID, k.Name, k.Role, keyState(k), when(&k.ExpiresAt), when(k.LastUsedAt), k.CreatedBy}
	}))
}

// showKey writes only the token on stdout, so that it can be piped to a secret store.
func (c *CLI) showKey(k api.NewAPIKey) error {
	if c.global.JSON {
		return c.show(k, nil, nil)
	}
	fmt.Fprintf(c.Stderr, "key %s (%s, %s), valid until %s. It is not shown again:\n", k.Key.ID, printable(k.Key.Name), k.Key.Role, when(&k.Key.ExpiresAt))
	fmt.Fprintln(c.Stdout, k.Token)
	return nil
}

type keyCreateCmd struct {
	cli  *CLI
	Role string        `long:"role" default:"scanner" choice:"scanner" choice:"viewer" description:"what the key can do"`
	TTL  time.Duration `long:"ttl" value-name:"DURATION" description:"duration, e.g. 720h (default: that of the server)"`
	Args struct {
		Name string `positional-arg-name:"name" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (k *keyCreateCmd) Execute([]string) error {
	var out api.NewAPIKey
	in := api.CreateAPIKeyRequest{Name: k.Args.Name, Role: k.Role, TTLSeconds: int64(k.TTL / time.Second)}
	if err := k.cli.callProject("POST", in, &out, "keys"); err != nil {
		return err
	}
	return k.cli.showKey(out)
}

type keyRotateCmd struct {
	cli   *CLI
	Grace time.Duration `long:"grace" default:"24h" description:"how long the old key keeps working, 0 to revoke it at once"`
	TTL   time.Duration `long:"ttl" value-name:"DURATION" description:"duration of the new key (default: that of the server)"`
	Args  struct {
		ID string `positional-arg-name:"key-id" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (k *keyRotateCmd) Execute([]string) error {
	grace := int64(k.Grace / time.Second)
	var out api.NewAPIKey
	if err := k.cli.callProject("POST", api.RotateAPIKeyRequest{GraceSeconds: &grace, TTLSeconds: int64(k.TTL / time.Second)}, &out, "keys", k.Args.ID, "rotate"); err != nil {
		return err
	}
	return k.cli.showKey(out)
}

func (c *CLI) keyRevoke(id string) error {
	return c.done(c.callProject("DELETE", nil, nil, "keys", id), "key %s revoked", id)
}

func (c *CLI) gitCredentialList() error {
	var l api.GitCredentialList
	if err := c.callProject("GET", nil, &l, "git-credentials"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"HOST", "USERNAME", "UPDATED", "BY"}, rows(l.Items, func(g api.GitCredential) []string {
		return []string{g.Host, g.Username, when(&g.UpdatedAt), g.CreatedBy}
	}))
}

type gitCredentialSetCmd struct {
	cli      *CLI
	Username string `short:"u" long:"username" default:"git" description:"username; most servers ignore it when a token is used"`
	Args     struct {
		Host string `positional-arg-name:"host" description:"e.g. github.com" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (g *gitCredentialSetCmd) Execute([]string) error {
	c := g.cli
	token, err := prompt.Secret(c.Stdin, c.Stderr, "Token for "+g.Args.Host, false)
	if err != nil {
		return err
	}
	return c.done(c.callProject("PUT", api.SetGitCredentialRequest{Username: g.Username, Token: token}, nil, "git-credentials", g.Args.Host),
		"credential of %s saved", g.Args.Host)
}

func (c *CLI) gitCredentialRemove(host string) error {
	return c.done(c.callProject("DELETE", nil, nil, "git-credentials", host), "credential of %s removed", host)
}

func (c *CLI) userList() error {
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	items, err := pages(c, cl, client.Path("users"), nil, 0, func(l api.UserList) ([]api.User, string) { return l.Items, l.NextCursor })
	if err != nil {
		return err
	}
	return c.show(items, []string{"USERNAME", "ROLE", "LOGIN", "STATE", "CREATED"}, rows(items, func(u api.User) []string {
		state := "active"
		if u.DisabledAt != nil {
			state = "disabled"
		}
		return []string{u.Username, u.GlobalRole, u.Login, state, when(&u.CreatedAt)}
	}))
}

type userCreateCmd struct {
	cli  *CLI
	Role string `long:"role" choice:"system-admin" choice:"security-admin" choice:"user-admin" choice:"auditor" description:"administrative role (default: none)"`
	OIDC bool   `long:"oidc" description:"the user logs in with the identity provider, where they have this username"`
	LDAP bool   `long:"ldap" description:"the user logs in with the password of the directory, where they have this username"`
	Args struct {
		Username string `positional-arg-name:"username" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (u *userCreateCmd) Execute([]string) error {
	c := u.cli
	in := api.CreateUserRequest{Username: u.Args.Username, OIDC: u.OIDC, LDAP: u.LDAP, GlobalRole: u.Role}
	if !u.OIDC && !u.LDAP {
		var err error
		if in.Password, err = prompt.Secret(c.Stdin, c.Stderr, "Password for "+u.Args.Username, true); err != nil {
			return err
		}
	}
	return c.done(c.call("POST", client.Path("users"), in, nil),
		"user %s created", u.Args.Username)
}

func (c *CLI) userDisabled(disabled bool) func(string) error {
	state := "enabled"
	if disabled {
		state = "disabled"
	}
	return func(name string) error {
		return c.done(c.call("PATCH", client.Path("users", name), api.UpdateUserRequest{Disabled: &disabled}, nil), "user %s %s", name, state)
	}
}

func (c *CLI) userResetPassword(name string) error {
	pw, err := prompt.Secret(c.Stdin, c.Stderr, "New password for "+name, true)
	if err != nil {
		return err
	}
	return c.done(c.call("PUT", client.Path("users", name, "password"), api.SetPasswordRequest{Password: pw}, nil), "password of %s changed", name)
}

func (c *CLI) userSetOIDC(name string) error {
	return c.done(c.call("PUT", client.Path("users", name, "oidc"), nil, nil), "%s now logs in with the identity provider", name)
}

func (c *CLI) userSetLDAP(name string) error {
	return c.done(c.call("PUT", client.Path("users", name, "ldap"), nil, nil), "%s now logs in with the directory", name)
}

type userSetRoleCmd struct {
	cli  *CLI
	Args struct {
		Username string `positional-arg-name:"username"`
		Role     string `positional-arg-name:"role" description:"system-admin, security-admin, user-admin, auditor or none"`
	} `positional-args:"yes" required:"yes"`
}

// Execute implements flags.Commander.
func (u *userSetRoleCmd) Execute([]string) error {
	c, a := u.cli, u.Args
	path := client.Path("users", a.Username, "role")
	if a.Role == "none" {
		return c.done(c.call("DELETE", path, nil, nil), "%s has no administrative role", a.Username)
	}
	return c.done(c.call("PUT", path, api.SetGlobalRoleRequest{Role: a.Role}, nil), "%s is now %s", a.Username, a.Role)
}

func (c *CLI) audit(limit int) error {
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	query := url.Values{}
	if c.global.Project != "" {
		query.Set("project", c.global.Project)
	}
	items, err := pages(c, cl, client.Path("audit"), query, limit, func(l api.AuditList) ([]api.AuditEvent, string) { return l.Items, l.NextCursor })
	if err != nil {
		return err
	}
	return c.show(items, []string{"TIME", "WHO", "ACTION", "OBJECT", "OUTCOME", "FROM"}, rows(items, func(e api.AuditEvent) []string {
		object := e.ObjectType + " " + e.ObjectID
		for _, k := range []string{"username", "slug", "name", "target"} {
			if v := e.Details[k]; v != "" {
				object = e.ObjectType + " " + v
				break
			}
		}
		return []string{when(&e.At), e.ActorName, e.Action, object, e.Outcome, e.RemoteAddr}
	}))
}

func (c *CLI) pluginList() error {
	var l api.PluginList
	if err := c.call("GET", client.Path("plugins"), nil, &l); err != nil {
		return err
	}
	return c.show(l.Items, []string{"NAME", "KINDS", "ACTIVE", "FORMATS", "DESCRIPTION"}, rows(l.Items, func(p api.Plugin) []string {
		active := "no"
		if p.Active {
			active = "yes"
		}
		return []string{p.Name, strings.Join(p.Kinds, ","), active, strings.Join(p.Formats, ","), p.Description}
	}))
}

type configInitCmd struct {
	cli   *CLI
	Force bool `long:"force" description:"overwrite an existing file"`
	Args  struct {
		Path string `positional-arg-name:"path" description:"file to write (default ./chark.yml)"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (i *configInitCmd) Execute([]string) error {
	path := i.Args.Path
	if path == "" {
		path = config.FileName
	}
	flag := os.O_CREATE | os.O_WRONLY | os.O_EXCL
	if i.Force {
		flag = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flag, 0o644)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists (use --force to overwrite it)", path)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(config.ClientSample)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintln(i.cli.Stdout, "written", path)
	return nil
}

func (c *CLI) configValidate() error {
	cfg, err := config.LoadClient(c.global.Config)
	if err != nil {
		return err
	}
	if cfg.Server != "" {
		if _, err := client.Server(cfg.Server); err != nil {
			return err
		}
	}
	src := cfg.Path
	if src == "" {
		src = "defaults (no chark.yml found)"
	}
	return c.show(cfg, nil, [][]string{{"configuration ok", src}, {"server", cfg.Server}, {"project", cfg.Project}, {"exclude", strings.Join(cfg.Exclude, ", ")}})
}

func (c *CLI) version() error {
	return c.show(api.Version{Version: version.Version, Commit: version.Commit}, nil, [][]string{{strings.TrimSpace("chark " + version.Version + " " + version.Commit)}})
}
