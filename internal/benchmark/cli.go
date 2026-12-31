package benchmark

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jessevdk/go-flags"

	"github.com/joeg-ita/chark/internal/gitfetch"
)

// CLI is the command line of chark-bench.
type CLI struct {
	Stdout, Stderr io.Writer
	Now            func() time.Time
	GitHub         string // address of its API
	Pause          time.Duration
	Fetch          func(ctx context.Context, url, commit, tmp, dir string) error
}

// Fetch downloads a commit of a public repository.
func Fetch(ctx context.Context, url, commit, tmp, dir string) error {
	_, err := gitfetch.New(gitfetch.Config{Enabled: true, MaxSize: 1 << 30}).Fetch(ctx, url, commit, nil, tmp, dir)
	return err
}

type command struct{ run func() error }

// Execute implements flags.Commander.
func (c *command) Execute([]string) error { return c.run() }

// Run runs a command and returns its exit code.
func (c *CLI) Run(ctx context.Context, args []string) int {
	var global struct {
		Dir string `short:"d" long:"dir" default:"benchmark" description:"directory of the benchmark"`
	}
	p := flags.NewNamedParser("chark-bench", flags.HelpFlag|flags.PassDoubleDash)
	_, err := p.AddGroup("Global options", "", &global)
	add := func(name, short string, cmd any) {
		if err == nil {
			_, err = p.AddCommand(name, short, "", cmd)
		}
	}
	dir := func() Dir { return Dir(global.Dir) }

	draw := &struct {
		command
		Seed     string   `long:"seed" required:"yes" description:"text chosen by who writes the reference"`
		Language []string `long:"language" description:"instead of the default ones, repeatable"`
		Skip     []string `long:"skip" value-name:"OWNER/NAME=REASON" description:"a project to leave out, repeatable: only a library of cryptography, or one that does not build a program"`
	}{}
	draw.run = func() error {
		if err := dir().free(); err != nil {
			return err
		}
		skip := map[string]string{}
		for _, s := range draw.Skip {
			name, why, _ := strings.Cut(s, "=")
			if why == "" {
				return fmt.Errorf("--skip %s: the reason is required", s)
			}
			skip[strings.ToLower(name)] = why
		}
		langs := draw.Language
		if len(langs) == 0 {
			langs = Languages
		}
		d := &Drawer{API: c.GitHub, Client: &http.Client{Timeout: time.Minute}, Token: os.Getenv("GITHUB_TOKEN"), Pause: c.Pause, Now: c.Now(), Log: c.Stderr}
		s, err := d.Draw(ctx, draw.Seed, langs, skip)
		if err != nil {
			return err
		}
		return dir().SaveSelection(s)
	}
	add("draw", "Draw the projects on GitHub and write projects.yaml", draw)

	fetch := &struct {
		command
		Args struct {
			To string `positional-arg-name:"directory" required:"yes"`
		} `positional-args:"yes"`
	}{}
	fetch.run = func() error {
		s, err := dir().Selection()
		if err != nil {
			return err
		}
		for _, p := range s.Projects {
			to := filepath.Join(fetch.Args.To, p.ID)
			if _, err := os.Stat(to); err == nil {
				continue
			}
			if err := os.MkdirAll(fetch.Args.To, 0o755); err != nil {
				return err
			}
			tmp, err := os.MkdirTemp(fetch.Args.To, ".git-")
			if err != nil {
				return err
			}
			// Under another name until it is whole.
			err = c.Fetch(ctx, p.URL, p.Commit, filepath.Join(tmp, "git"), filepath.Join(tmp, "tree"))
			if err == nil {
				err = os.Rename(filepath.Join(tmp, "tree"), to)
			}
			if err = errors.Join(err, os.RemoveAll(tmp)); err != nil {
				return fmt.Errorf("%s: %w", p.ID, err)
			}
			fmt.Fprintln(c.Stdout, to)
		}
		return nil
	}
	add("fetch", "Download the sources of the projects, each in a directory with its ID", fetch)

	sheet := &struct {
		command
		Args struct {
			ID      string `positional-arg-name:"project" required:"yes"`
			Sources string `positional-arg-name:"sources" required:"yes"`
		} `positional-args:"yes"`
	}{}
	sheet.run = func() error {
		n, err := dir().Sheet(sheet.Args.ID, sheet.Args.Sources)
		if err == nil {
			fmt.Fprintf(c.Stdout, "%s: %d files to read\n", dir().reference(sheet.Args.ID), n)
		}
		return err
	}
	add("sheet", "Write the reference of a project, to fill in", sheet)

	add("check", "Check the references", &command{func() error {
		s, err := dir().Selection()
		if err != nil {
			return err
		}
		var errs []error
		done := 0
		for _, p := range s.Projects {
			_, err := dir().Reference(p)
			switch {
			case err == nil:
				done++
			case errors.Is(err, fs.ErrNotExist):
				fmt.Fprintf(c.Stdout, "%s: not begun\n", p.ID)
			default:
				errs = append(errs, err)
			}
		}
		fmt.Fprintf(c.Stdout, "%d of %d references are finished\n", done, len(s.Projects))
		return errors.Join(errs...)
	}})

	result := &struct {
		command
		Version string `long:"version" required:"yes" description:"of the tool"`
		Command string `long:"command" description:"how it was run"`
		Status  string `long:"status" default:"done" choice:"done" choice:"failed" choice:"unsupported" description:"how it went"`
		Reason  string `long:"reason" description:"why it is not done"`
		Root    string `long:"root" description:"directory of the sources in the document, if the paths begin with it"`
		Args    struct {
			Tool     string `positional-arg-name:"tool" required:"yes"`
			ID       string `positional-arg-name:"project" required:"yes"`
			Document string `positional-arg-name:"cyclonedx.json"`
		} `positional-args:"yes"`
	}{}
	result.run = func() error {
		r := Result{Version: result.Version, Command: result.Command, Date: c.Now().Format(time.DateOnly), Status: result.Status, Reason: result.Reason}
		if (result.Args.Document != "") != (r.Status == Done) {
			return errors.New("the document is required for a tool that is done, and only for that")
		}
		if r.Status == Done {
			f, err := os.Open(result.Args.Document)
			if err != nil {
				return err
			}
			defer f.Close()
			if r.Findings, err = Findings(f, result.Root); err != nil {
				return fmt.Errorf("%s: %w", result.Args.Document, err)
			}
		}
		return dir().Add(result.Args.Tool, result.Args.ID, r)
	}
	add("add", "Record what a tool found in a project", result)

	score := &struct {
		command
		Verbose bool `short:"v" long:"verbose" description:"list each mistake"`
	}{}
	score.run = func() error {
		s, err := dir().Score()
		if err != nil {
			return err
		}
		return s.Write(c.Stdout, score.Verbose)
	}
	add("score", "Compare the tools with the references", score)
	if err != nil {
		panic(err)
	}

	_, err = p.ParseArgs(args)
	var fe *flags.Error
	switch {
	case err == nil:
		return 0
	case errors.As(err, &fe) && fe.Type == flags.ErrHelp:
		fmt.Fprintln(c.Stdout, fe.Message)
		return 0
	}
	fmt.Fprintln(c.Stderr, "chark-bench:", err)
	return 2
}
