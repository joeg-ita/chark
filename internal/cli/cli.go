// Package cli implements the chark command line with go-flags.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jessevdk/go-flags"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Exit codes.
const (
	ExitOK     = 0
	ExitPolicy = 1 // a policy or --fail-on violation (from milestone M2)
	ExitError  = 2
)

// Global are the options common to every command.
type Global struct {
	Config    string `short:"c" long:"config" description:"configuration file (default ./chark.yml, then ~/.config/chark/chark.yml)" env:"CHARK_CONFIG"`
	Verbose   []bool `short:"v" long:"verbose" description:"more log output (-vv for debug)"`
	Quiet     bool   `short:"q" long:"quiet" description:"only errors in the log"`
	LogFormat string `long:"log-format" choice:"text" choice:"json" default:"text" description:"log format on stderr"`
}

// CLI holds the streams and the state shared by the commands.
type CLI struct {
	Stdout, Stderr io.Writer
	global         Global
	ctx            context.Context
	logger         *slog.Logger
}

// Main runs the command line and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := &CLI{Stdout: os.Stdout, Stderr: os.Stderr}
	return c.Run(ctx, args)
}

// Run parses the arguments and runs the command.
func (c *CLI) Run(ctx context.Context, args []string) int {
	c.ctx = ctx
	p := flags.NewNamedParser("chark", flags.HelpFlag|flags.PassDoubleDash)
	p.ShortDescription = "SBOM, CBOM, vulnerabilities and post-quantum readiness of code and artifacts"
	p.LongDescription = "chark scans a codebase or an artifact (jar, war, ear, wheel, Go binary, archive) " +
		"and produces standard reports: CycloneDX and SPDX SBOMs, and from the next milestones " +
		"CBOMs, vulnerabilities, VEX and post-quantum readiness."
	if _, err := p.AddGroup("Global options", "", &c.global); err != nil {
		panic(err)
	}
	c.addCommands(p)
	p.CommandHandler = func(cmd flags.Commander, args []string) error {
		c.logger = newLogger(c.Stderr, c.global)
		if cmd == nil {
			return nil
		}
		return cmd.Execute(args)
	}
	_, err := p.ParseArgs(args)
	if err == nil {
		return ExitOK
	}
	var fe *flags.Error
	if errors.As(err, &fe) && fe.Type == flags.ErrHelp {
		fmt.Fprintln(c.Stdout, fe.Message)
		return ExitOK
	}
	var ec exitCode
	if errors.As(err, &ec) {
		if ec.err != nil {
			fmt.Fprintln(c.Stderr, "chark:", ec.err)
		}
		return ec.code
	}
	fmt.Fprintln(c.Stderr, "chark:", err)
	return ExitError
}

// exitCode carries a specific exit code out of a command.
type exitCode struct {
	code int
	err  error
}

func (e exitCode) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit %d", e.code)
	}
	return e.err.Error()
}

func (c *CLI) addCommands(p *flags.Parser) {
	add := func(name, short, long string, cmd any) *flags.Command {
		pc, err := p.AddCommand(name, short, long, cmd)
		if err != nil {
			panic(err)
		}
		return pc
	}
	add("scan", "Scan a target and write the reports",
		"Scans a directory, an artifact or an archive. Without --format the result is a table\n"+
			"on stdout. Formats: table, chark-json, cyclonedx-json, cyclonedx-xml, spdx-json.\n"+
			"A format followed by =FILE is written to that file: -f cyclonedx-json=bom.json.",
		&scanCmd{cli: c, defaultFormat: "table"})
	add("sbom", "Write the SBOM of a target (CycloneDX JSON on stdout by default)",
		"Same as scan, with cyclonedx-json as the default format.",
		&scanCmd{cli: c, defaultFormat: "cyclonedx-json"})
	add("report", "Render the reports of a saved scan (chark-json)",
		"Reads a chark-json file written by scan -f chark-json=FILE and writes it in other formats,\n"+
			"without scanning again.",
		&reportCmd{cli: c})
	pl := add("plugin", "Plugins", "Information on the plugins.", &struct{}{})
	if _, err := pl.AddCommand("list", "List the plugins", "Lists the registered plugins, their kinds and whether they are active.", &pluginListCmd{cli: c}); err != nil {
		panic(err)
	}
	cf := add("config", "Configuration", "Configuration file helpers.", &struct{}{})
	if _, err := cf.AddCommand("init", "Write a commented chark.yml", "Writes a configuration with the defaults, commented.", &configInitCmd{cli: c}); err != nil {
		panic(err)
	}
	if _, err := cf.AddCommand("validate", "Check the configuration", "Reads the configuration and activates the plugins without scanning.", &configValidateCmd{cli: c}); err != nil {
		panic(err)
	}
	add("version", "Print the version", "Prints the chark version.", &versionCmd{cli: c})
}

func newLogger(w io.Writer, g Global) *slog.Logger {
	level := slog.LevelWarn
	switch {
	case g.Quiet:
		level = slog.LevelError
	case len(g.Verbose) == 1:
		level = slog.LevelInfo
	case len(g.Verbose) > 1:
		level = slog.LevelDebug
	}
	opts := &slog.HandlerOptions{Level: level}
	if g.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// PluginFlags are the options to choose the plugins.
type PluginFlags struct {
	Enable  []string `long:"enable" value-name:"PLUGIN" description:"activate a plugin (repeatable)"`
	Disable []string `long:"disable" value-name:"PLUGIN" description:"deactivate a plugin (repeatable)"`
}

// setup loads the configuration and activates the plugins.
func (c *CLI) setup(pf PluginFlags) (*config.Config, *plugin.Registry, error) {
	cfg, err := config.Load(c.global.Config)
	if err != nil {
		return nil, nil, err
	}
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{Enable: pf.Enable, Disable: pf.Disable}, c.logger); err != nil {
		return nil, nil, err
	}
	return cfg, reg, nil
}
