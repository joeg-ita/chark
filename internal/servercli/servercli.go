// Package servercli implements the command line of chark-server.
package servercli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jessevdk/go-flags"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/authn"
	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/ldap"
	"github.com/joeg-ita/chark/internal/metrics"
	"github.com/joeg-ita/chark/internal/oidc"
	"github.com/joeg-ita/chark/internal/prompt"
	"github.com/joeg-ita/chark/internal/server"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// shutdownTimeout is how long the requests in progress can last after a SIGTERM.
const shutdownTimeout = 30 * time.Second

// CLI holds the streams and the global options.
type CLI struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer

	ctx    context.Context
	logger *slog.Logger
	global struct {
		Config    string `short:"c" long:"config" description:"configuration file (default ./chark-server.yml)" env:"CHARK_SERVER_CONFIG"`
		LogFormat string `long:"log-format" choice:"text" choice:"json" default:"text" description:"log format on stderr"`
	}
}

// Main runs the command line and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return (&CLI{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}).Run(ctx, args)
}

// command adapts a function to go-flags.
type command struct{ run func() error }

// Execute implements flags.Commander.
func (c *command) Execute([]string) error { return c.run() }

type userArgs struct {
	run  func(username string) error
	Args struct {
		Username string `positional-arg-name:"username" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (u *userArgs) Execute([]string) error { return u.run(authn.NormalizeUsername(u.Args.Username)) }

type initArgs struct {
	cli  *CLI
	Args struct {
		Path string `positional-arg-name:"path" description:"file to write (default ./chark-server.yml)"`
	} `positional-args:"yes"`
}

// Run parses the arguments and runs the command: 0 success, 2 error.
func (c *CLI) Run(ctx context.Context, args []string) int {
	c.ctx = ctx
	if len(args) == 1 && args[0] == "--version" {
		args = []string{"version"}
	}
	p := flags.NewNamedParser("chark-server", flags.HelpFlag|flags.PassDoubleDash)
	p.LongDescription = "The chark API server. The database URL is read from " + config.DatabaseURLEnv + " or from the file in database.url_file."
	if _, err := p.AddGroup("Global options", "", &c.global); err != nil {
		panic(err)
	}
	add := func(parent *flags.Command, name, short string, cmd any) *flags.Command {
		pc, err := parent.AddCommand(name, short, "", cmd)
		if err != nil {
			panic(err)
		}
		return pc
	}
	add(p.Command, "serve", "Run the server", &command{c.serve})
	add(p.Command, "try", "Scan once and write the reports, without a database or a server", &tryCmd{cli: c})
	add(p.Command, "migrate", "Bring the database schema up to date", &command{c.migrate})
	admin := add(p.Command, "admin", "System administrators", &struct{}{})
	add(admin, "create", "Create a system-admin; the password is read from the terminal or stdin", &userArgs{run: c.adminCreate})
	add(admin, "reset-password", "Set a new password for a user, read from the terminal or stdin", &userArgs{run: c.resetPassword})
	cfg := add(p.Command, "config", "Configuration", &struct{}{})
	add(cfg, "init", "Write a commented chark-server.yml", &initArgs{cli: c})
	add(cfg, "validate", "Check the configuration", &command{c.configValidate})
	vulns := add(p.Command, "vulndb", "Vulnerability database", &struct{}{})
	add(vulns, "update", "Download what changed in the public databases", &command{c.vulnUpdate})
	add(vulns, "status", "Show the data loaded", &command{c.vulnStatus})
	add(vulns, "keygen", "Make the keys that sign the snapshots: FILE and FILE.pub", &fileArgs{run: c.vulnKeygen})
	add(vulns, "export", "Write a signed snapshot of the data, for a server without the Internet: FILE and FILE.sig", &exportArgs{cli: c})
	add(vulns, "import", "Load a snapshot, after checking its signature", &importArgs{cli: c})
	add(vulns, "verify", "Check the signature of a snapshot, without loading it", &verifyArgs{cli: c})
	// Not for people: serve runs it for each scan.
	add(p.Command, jobs.WorkerCommand, "Do a scan for the server", &command{c.scanWorker}).Hidden = true
	add(p.Command, "version", "Print the version", &command{c.version})
	p.CommandHandler = func(cmd flags.Commander, args []string) error {
		var h slog.Handler = slog.NewTextHandler(c.Stderr, nil)
		if c.global.LogFormat == "json" {
			h = slog.NewJSONHandler(c.Stderr, nil)
		}
		c.logger = slog.New(h)
		return cmd.Execute(args)
	}
	_, err := p.ParseArgs(args)
	var fe *flags.Error
	switch {
	case err == nil:
		return 0
	case errors.As(err, &fe) && fe.Type == flags.ErrHelp:
		fmt.Fprintln(c.Stdout, fe.Message)
		return 0
	}
	fmt.Fprintln(c.Stderr, "chark-server:", err)
	return 2
}

func (c *CLI) scanWorker() error { return jobs.Worker(c.Stdin, c.Stdout, c.Stderr) }

// open loads the configuration, connects to the database and migrates it.
func (c *CLI) open() (*config.Server, *postgres.Store, error) {
	cfg, err := config.LoadServer(c.global.Config)
	if err != nil {
		return nil, nil, err
	}
	url, err := cfg.DatabaseURL()
	if err != nil {
		return nil, nil, err
	}
	st, err := postgres.Open(c.ctx, url, cfg.Database.MaxConns)
	if err != nil {
		return nil, nil, err
	}
	n, err := st.Migrate(c.ctx)
	if err != nil {
		st.Close()
		return nil, nil, fmt.Errorf("migrating the database: %w", err)
	}
	if n > 0 {
		c.logger.Info("database migrated", "applied", n)
	}
	return cfg, st, nil
}

func authConfig(cfg *config.Server) authn.Config {
	a := authn.DefaultConfig()
	a.SessionTTL, a.KeyDefaultTTL, a.KeyMaxTTL = cfg.Auth.SessionTTL, cfg.Auth.APIKeyDefaultTTL, cfg.Auth.APIKeyMaxTTL
	o := cfg.Auth.OIDC
	a.OIDC = oidc.Config{Issuer: o.Issuer, ClientID: o.ClientID, UsernameClaim: o.UsernameClaim, GroupsClaim: o.GroupsClaim, Scopes: o.Scopes, CreateUsers: o.CreateUsers, RedirectPort: o.RedirectPort, WebRedirect: cfg.WebRedirect()}
	return a
}

// identity adds to authConfig the secrets for the provider and for the directory.
func identity(cfg *config.Server) (authn.Config, error) {
	a := authConfig(cfg)
	var err error
	if a.OIDC.ClientSecret, err = cfg.OIDCSecret(); err != nil {
		return a, err
	}
	l := cfg.Auth.LDAP
	a.LDAP = ldap.Config{URL: l.URL, StartTLS: l.StartTLS, BindDN: l.BindDN, UserBase: l.UserBase, UserFilter: l.UserFilter, UsernameAttribute: l.UsernameAttribute,
		IDAttribute: l.IDAttribute, GroupBase: l.GroupBase, GroupFilter: l.GroupFilter, GroupName: l.GroupAttribute, CreateUsers: l.CreateUsers}
	if a.LDAP.BindPassword, err = cfg.LDAPPassword(); err != nil {
		return a, err
	}
	if l.URL != "" && l.CAFile != "" {
		if a.LDAP.CA, err = os.ReadFile(l.CAFile); err != nil {
			return a, fmt.Errorf("auth.ldap.ca_file: %w", err)
		}
	}
	return a, nil
}

func (c *CLI) serve() error {
	cfg, st, err := c.open()
	if err != nil {
		return err
	}
	defer st.Close()
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg.Engine(), app.Selection{}, c.logger); err != nil {
		return err
	}
	defer reg.Close()
	ac, err := identity(cfg)
	if err != nil {
		return err
	}
	auth, err := authn.New(st, ac, c.logger)
	if err != nil {
		return err
	}
	jc, err := jobs.FromServer(cfg)
	if err != nil {
		return err
	}
	m := metrics.New(st.CountQueued)
	jc.Metrics, jc.Vulns = m, st
	if err := isolate(cfg, &jc); err != nil {
		return err
	}
	js, err := jobs.New(st, jc, c.logger)
	if err != nil {
		return err
	}
	h, err := server.New(server.Options{Store: st, Auth: auth, Jobs: js, Logger: c.logger, Plugins: plugins(reg), MaxDepth: cfg.Scan.MaxDepth,
		TrustedProxies: cfg.TrustedProxies, Ready: st.Ping, LoginWindow: ac.LoginWindow, Metrics: m, Web: cfg.Web.Enabled})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	if cfg.MetricsListen != "" {
		mln, err := net.Listen("tcp", cfg.MetricsListen)
		if err != nil {
			return fmt.Errorf("metrics_listen: %w", err)
		}
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", m)
		srv := &http.Server{Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
		defer srv.Close()
		go func() { _ = srv.Serve(mln) }() // ends with Close
		c.logger.Info("metrics", "address", mln.Addr().String())
	}
	go c.every(time.Hour, "deleting the expired sessions", auth.Cleanup)
	if every := cfg.Auth.LDAP.RefreshEvery; auth.HasLDAP() && every > 0 {
		go c.every(every, "reading again the groups of the directory", auth.RefreshLDAP)
	}
	// The scans stop with the server, also when it is an error that stops it.
	ctx, stop := context.WithCancel(c.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		if every := cfg.VulnDB.UpdateEvery; every > 0 {
			wg.Go(func() { c.updater(cfg, st).Run(ctx, every) })
		}
		js.Run(ctx)
		wg.Wait()
	}()
	err = c.listen(ln, h, cfg)
	stop()
	<-done
	return err
}

// isolate has the scans done by other processes of this program, if the configuration says so.
func isolate(cfg *config.Server, jc *jobs.Config) error {
	if !cfg.Scan.Isolate {
		return nil
	}
	exe, err := os.Executable()
	jc.Isolate = []string{exe, jobs.WorkerCommand}
	return err
}

// listen serves until the context ends, then lets the requests in progress finish.
func (c *CLI) listen(ln net.Listener, h http.Handler, cfg *config.Server) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(c.logger.Handler(), slog.LevelWarn),
	}
	done := make(chan error, 1)
	go func() {
		if cfg.TLS.Cert != "" {
			done <- srv.ServeTLS(ln, cfg.TLS.Cert, cfg.TLS.Key)
		} else {
			done <- srv.Serve(ln)
		}
	}()
	c.logger.Info("listening", "address", ln.Addr().String(), "tls", cfg.TLS.Cert != "", "version", version.Version)
	select {
	case err := <-done:
		return err
	case <-c.ctx.Done():
	}
	c.logger.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return srv.Shutdown(ctx)
}

// every does something now and then periodically, until the server stops.
func (c *CLI) every(period time.Duration, what string, fn func(context.Context) error) {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		if err := fn(c.ctx); err != nil && c.ctx.Err() == nil {
			c.logger.Error(what, "error", err)
		}
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func plugins(reg *plugin.Registry) []api.Plugin {
	out := []api.Plugin{}
	for _, n := range reg.Registered() {
		info, _ := reg.Info(n)
		v := api.Plugin{Name: n, Description: info.Description, Kinds: []string{}}
		if p, ok := reg.Get(n); ok {
			v.Active, v.Kinds = true, plugin.Kinds(p)
			if r, ok := p.(plugin.Reporter); ok {
				v.Formats = r.Formats()
			}
		}
		out = append(out, v)
	}
	return out
}

func (c *CLI) migrate() error {
	_, st, err := c.open()
	if err != nil {
		return err
	}
	st.Close()
	fmt.Fprintln(c.Stdout, "the database schema is up to date")
	return nil
}

// withPassword reads a password and runs fn in a transaction with the audit event.
func (c *CLI) withPassword(action string, fn func(tx store.Store, hash string) (store.User, error)) error {
	cfg, st, err := c.open()
	if err != nil {
		return err
	}
	defer st.Close()
	auth, err := authn.New(st, authConfig(cfg), c.logger)
	if err != nil {
		return err
	}
	pw, err := prompt.Secret(c.Stdin, c.Stderr, "Password", true)
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	return st.Tx(c.ctx, func(tx store.Store) error {
		u, err := fn(tx, hash)
		if err != nil {
			return err
		}
		return tx.AppendAudit(c.ctx, store.AuditEvent{At: time.Now(), ActorKind: "system", ActorName: "chark-server", Action: action,
			ObjectType: "user", ObjectID: u.ID, Outcome: store.OutcomeSuccess, Details: map[string]string{"username": u.Username}})
	})
}

func (c *CLI) adminCreate(username string) error {
	err := c.withPassword("user.create", func(tx store.Store, hash string) (store.User, error) {
		return tx.CreateUser(c.ctx, store.User{Username: username, PasswordHash: hash, GlobalRole: authz.SystemAdmin, CreatedAt: time.Now()})
	})
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	fmt.Fprintf(c.Stdout, "system-admin %s created\n", username)
	return nil
}

func (c *CLI) resetPassword(username string) error {
	err := c.withPassword("user.password", func(tx store.Store, hash string) (store.User, error) {
		u, err := tx.UserByName(c.ctx, username)
		if err != nil {
			return u, err
		}
		return tx.UpdateUser(c.ctx, u.ID, store.UserUpdate{PasswordHash: &hash}, time.Now())
	})
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	fmt.Fprintf(c.Stdout, "password of %s changed\n", username)
	return nil
}

// Execute writes the sample configuration; it never overwrites a file.
func (i *initArgs) Execute([]string) error {
	path := i.Args.Path
	if path == "" {
		path = config.ServerFileName
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(config.ServerSample)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintln(i.cli.Stdout, "written", path)
	return nil
}

func (c *CLI) configValidate() error {
	cfg, err := config.LoadServer(c.global.Config)
	if err != nil {
		return err
	}
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg.Engine(), app.Selection{}, c.logger); err != nil {
		return err
	}
	defer reg.Close()
	if _, err := jobs.FromServer(cfg); err != nil { // reads the key of the credentials
		return err
	}
	ac, err := identity(cfg)
	if err != nil {
		return err
	}
	if ac.LDAP.URL != "" { // the filters and the authority
		if _, err := ldap.New(ac.LDAP); err != nil {
			return fmt.Errorf("auth.ldap: %w", err)
		}
	}
	src := cfg.Path
	if src == "" {
		src = "defaults (no " + config.ServerFileName + " found)"
	}
	fmt.Fprintf(c.Stdout, "configuration ok: %s\nactive plugins: %s\n", src, strings.Join(reg.Active(), ", "))
	return nil
}

func (c *CLI) version() error {
	fmt.Fprintln(c.Stdout, strings.TrimSpace("chark-server "+version.Version+" "+version.Commit))
	return nil
}
