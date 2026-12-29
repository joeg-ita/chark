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

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

// Exit codes.
const (
	ExitOK     = 0
	ExitPolicy = 1 // a --fail-on violation
	ExitError  = 2
)

// Global are the options common to every command.
type Global struct {
	Server    string `long:"server" value-name:"URL" description:"address of the server (default: server of chark.yml)" env:"CHARK_SERVER"`
	Project   string `short:"p" long:"project" value-name:"SLUG" description:"project (default: project of chark.yml, or the one of the API key)" env:"CHARK_PROJECT"`
	JSON      bool   `long:"json" description:"write lists and objects as JSON"`
	Config    string `short:"c" long:"config" description:"configuration file (default ./chark.yml, then ~/.config/chark/chark.yml)" env:"CHARK_CONFIG"`
	Verbose   []bool `short:"v" long:"verbose" description:"more log output (-vv for debug)"`
	Quiet     bool   `short:"q" long:"quiet" description:"only errors in the log"`
	LogFormat string `long:"log-format" choice:"text" choice:"json" default:"text" description:"log format on stderr"`
}

// CLI holds the streams and the state shared by the commands.
type CLI struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// Browser opens a page; nil means that of the machine.
	Browser func(url string) error
	global  Global
	ctx     context.Context
	logger  *slog.Logger
}

// Main runs the command line and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := &CLI{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	return c.Run(ctx, args)
}

// Run parses the arguments and runs the command.
func (c *CLI) Run(ctx context.Context, args []string) int {
	c.ctx = ctx
	if len(args) == 1 && args[0] == "--version" { // chark search has an option with the same name
		args = []string{"version"}
	}
	p := flags.NewNamedParser("chark", flags.HelpFlag|flags.PassDoubleDash)
	p.ShortDescription = "SBOM, CBOM, vulnerabilities and post-quantum readiness of code and artifacts"
	p.LongDescription = "chark sends a codebase, an artifact (jar, war, ear, wheel, Go binary, archive) or the URL " +
		"of a git repository to a chark server, which scans it and produces standard reports: SBOMs, CBOMs, vulnerabilities, " +
		"VEX and post-quantum readiness, in CycloneDX, SPDX, SARIF, OpenVEX and HTML."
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
	if client.HasCode(err, api.CodeUnauthenticated) {
		err = fmt.Errorf("%w: run chark login, or check %s", err, apiKeyEnv)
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
