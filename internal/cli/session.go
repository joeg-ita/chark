package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/output"
	"github.com/joeg-ita/chark/internal/prompt"
	"github.com/joeg-ita/chark/pkg/api"
)

// apiKeyEnv is the variable with the API key, for automation.
const apiKeyEnv = "CHARK_API_KEY"

// session is a saved login.
type session struct {
	Username  string    `json:"username"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func credentialsPath() (string, error) {
	d, err := config.Dir()
	return filepath.Join(d, "credentials.json"), err
}

// sessions returns those saved, by server.
func sessions() (map[string]session, error) {
	out := map[string]session{}
	p, err := credentialsPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return out, nil
}

// saveSession replaces the session of a server; nil removes it.
func saveSession(server string, s *session) error {
	all, err := sessions()
	if err != nil {
		return err
	}
	delete(all, server)
	if s != nil {
		all[server] = *s
	}
	p, err := credentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return output.WriteFile(p, 0o600, func(w io.Writer) error { return json.NewEncoder(w).Encode(all) })
}

// server returns the configuration and the address of the server.
func (c *CLI) server() (*config.Client, string, error) {
	cfg, err := config.LoadClient(c.global.Config)
	if err != nil {
		return nil, "", err
	}
	raw := c.global.Server
	if raw == "" {
		raw = cfg.Server
	}
	if raw == "" {
		return nil, "", errors.New("no server: use --server, CHARK_SERVER or the key server of chark.yml")
	}
	s, err := client.Server(raw)
	return cfg, s, err
}

// connect returns a client with the credentials to use.
func (c *CLI) connect() (*client.Client, *config.Client, error) {
	cfg, server, err := c.server()
	if err != nil {
		return nil, nil, err
	}
	token := os.Getenv(apiKeyEnv)
	if token != "" {
		// Who changes the code being scanned could otherwise have the key sent to them.
		if c.global.Server == "" && cfg.Local {
			return nil, nil, fmt.Errorf("the API key is not sent to a server named only by ./%s: set CHARK_SERVER too", config.FileName)
		}
	} else {
		all, err := sessions()
		if err != nil {
			return nil, nil, err
		}
		s, ok := all[server]
		if !ok {
			return nil, nil, fmt.Errorf("no credentials for %s: run chark login, or set %s", server, apiKeyEnv)
		}
		if time.Now().After(s.ExpiresAt) {
			return nil, nil, errors.New("the session has expired: run chark login")
		}
		token = s.Token
	}
	cl, err := client.New(server, token)
	return cl, cfg, err
}

// call sends a JSON request.
func (c *CLI) call(method, path string, in, out any) error {
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	return cl.Do(c.ctx, method, path, in, out)
}

// project returns the slug to work on. An API key has only one project.
func (c *CLI) project(cl *client.Client, cfg *config.Client) (string, error) {
	if c.global.Project != "" {
		return c.global.Project, nil
	}
	if cfg.Project != "" {
		return cfg.Project, nil
	}
	var me api.Me
	if err := cl.Do(c.ctx, "GET", client.Path("me"), nil, &me); err != nil {
		return "", err
	}
	if len(me.Projects) == 1 {
		return me.Projects[0].Project, nil
	}
	return "", errors.New("no project: use --project, CHARK_PROJECT or the key project of chark.yml")
}

// callProject sends a JSON request on the project; parts are what follows it in the path.
func (c *CLI) callProject(method string, in, out any, parts ...string) error {
	cl, cfg, err := c.connect()
	if err != nil {
		return err
	}
	p, err := c.project(cl, cfg)
	if err != nil {
		return err
	}
	return cl.Do(c.ctx, method, client.Path(append([]string{"projects", p}, parts...)...), in, out)
}

type loginCmd struct {
	cli       *CLI
	Username  string `short:"u" long:"username" description:"log in with the password of this user, that is on the server or in its directory"`
	NoBrowser bool   `long:"no-browser" description:"do not open the browser: print the address, and accept on stdin the one where the browser ends"`
}

// Execute implements flags.Commander.
func (l *loginCmd) Execute([]string) error {
	c := l.cli
	cfg, server, err := c.server()
	if err != nil {
		return err
	}
	if l.Username == "" {
		// With an open session in the browser nobody would be asked anything.
		if c.global.Server == "" && cfg.Local {
			return fmt.Errorf("the login with the identity provider is not sent to a server named only by ./%s: set CHARK_SERVER too", config.FileName)
		}
		return c.loginOIDC(server, l.NoBrowser)
	}
	if l.NoBrowser {
		return errors.New("--no-browser is for the login without --username")
	}
	pw, err := prompt.Secret(c.Stdin, c.Stderr, "Password for "+l.Username+" on "+server, false)
	if err != nil {
		return err
	}
	cl, err := client.New(server, "")
	if err != nil {
		return err
	}
	var out api.LoginResponse
	if err := cl.Do(c.ctx, "POST", client.Path("auth", "login"), api.LoginRequest{Username: l.Username, Password: pw}, &out); err != nil {
		if client.HasCode(err, api.CodeUnauthenticated) {
			return errors.New("wrong username or password")
		}
		return err
	}
	return c.loggedIn(server, out.Username, out)
}

func (c *CLI) loggedIn(server, username string, out api.LoginResponse) error {
	if err := saveSession(server, &session{Username: username, Token: out.Token, ExpiresAt: out.ExpiresAt}); err != nil {
		return err
	}
	if os.Getenv(apiKeyEnv) != "" {
		c.logger.Warn(apiKeyEnv + " is set: it is used instead of the session")
	}
	fmt.Fprintf(c.Stdout, "%s logged in on %s until %s\n", printable(username), server, when(&out.ExpiresAt))
	return nil
}

func (c *CLI) logout() error {
	_, server, err := c.server()
	if err != nil {
		return err
	}
	all, err := sessions()
	if err != nil {
		return err
	}
	s, ok := all[server]
	if !ok {
		return fmt.Errorf("no session on %s", server)
	}
	cl, err := client.New(server, s.Token)
	if err != nil {
		return err
	}
	remote := cl.Do(c.ctx, "POST", client.Path("auth", "logout"), nil, nil)
	if err := saveSession(server, nil); err != nil {
		return err
	}
	if remote != nil && !client.HasCode(remote, api.CodeUnauthenticated) {
		return fmt.Errorf("the session was forgotten here, but not ended on the server: %w", remote)
	}
	fmt.Fprintln(c.Stdout, "logged out from", server)
	return nil
}

func (c *CLI) whoami() error {
	var me api.Me
	if err := c.call("GET", client.Path("me"), nil, &me); err != nil {
		return err
	}
	rows := [][]string{{"name", me.Name}, {"kind", me.Kind}}
	if me.GlobalRole != "" {
		rows = append(rows, []string{"role", me.GlobalRole})
	}
	for _, r := range me.GroupRoles {
		rows = append(rows, []string{"role by group", r})
	}
	for _, g := range me.Groups {
		rows = append(rows, []string{"group", g})
	}
	for _, p := range me.Projects {
		rows = append(rows, []string{"project", p.Project + " (" + p.Role + ")"})
	}
	return c.show(me, nil, rows)
}

func (c *CLI) password() error {
	in := c.Stdin
	var current, next string
	var err error
	if f, ok := in.(*os.File); ok && prompt.IsTerminal(f) {
		if current, err = prompt.Secret(in, c.Stderr, "Current password", false); err == nil {
			next, err = prompt.Secret(in, c.Stderr, "New password", true)
		}
	} else {
		var b []byte
		b, err = io.ReadAll(io.LimitReader(in, 1<<20))
		current, next, _ = strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
		next = strings.TrimSuffix(next, "\n")
	}
	if err != nil {
		return err
	}
	if err := c.call("PUT", client.Path("auth", "password"), api.ChangePasswordRequest{Current: current, New: next}, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "password changed: run chark login")
	return nil
}

// show writes a value as JSON, with --json, or as a table.
func (c *CLI) show(v any, header []string, rows [][]string) error {
	if c.global.JSON {
		enc := json.NewEncoder(c.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	tw := tabwriter.NewWriter(c.Stdout, 0, 0, 2, ' ', 0)
	if header != nil {
		rows = slices.Concat([][]string{header}, rows)
	}
	for _, r := range rows {
		for i, cell := range r {
			if cell = printable(cell); cell == "" {
				cell = "-"
			}
			if i > 0 {
				fmt.Fprint(tw, "\t")
			}
			fmt.Fprint(tw, cell)
		}
		fmt.Fprintln(tw)
	}
	return tw.Flush()
}

// printable keeps what others wrote, such as a name, from controlling the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func when(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04:05")
}
