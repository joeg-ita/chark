package servercli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/output"
	"github.com/joeg-ita/chark/internal/pqc"
)

type tryCmd struct {
	cli      *CLI
	Format   []string `short:"f" long:"format" value-name:"FORMAT[=FILE]" description:"output format, repeatable; =FILE writes to a file instead of stdout (default: table)"`
	Output   string   `short:"o" long:"output" value-name:"DIR" description:"directory for the relative FILEs of --format"`
	Profile  []string `long:"profile" value-name:"ID" description:"profile for post-quantum cryptography, repeatable or separated by commas"`
	Vulns    bool     `long:"vulns" description:"look for the vulnerabilities too: downloads the public data about the ecosystems found, and keeps nothing"`
	Name     string   `long:"name" value-name:"NAME" description:"name of what is scanned (default: from the path or the URL)"`
	Ref      string   `long:"ref" value-name:"REF" description:"branch, tag or commit of a git repository"`
	Platform string   `long:"platform" value-name:"OS/ARCH" description:"which one of an image that has many (default: linux/amd64)"`
	Exclude  []string `long:"exclude" value-name:"GLOB" description:"paths not to scan (repeatable)"`
	Args     struct {
		Path string `positional-arg-name:"path" required:"yes" description:"directory, artifact, archive, https URL of a git repository or docker://IMAGE of a registry"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (t *tryCmd) Execute([]string) error {
	c := t.cli
	outs, err := output.Parse(t.Format, "table", t.Output)
	if err != nil {
		return err
	}
	cfg, err := c.tryConfig()
	if err != nil {
		return err
	}
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg.Engine(), app.Selection{}, c.logger); err != nil {
		return errors.Join(err, reg.Close())
	}
	var formats []string
	for _, p := range plugins(reg) {
		formats = append(formats, p.Formats...)
	}
	if err := errors.Join(output.Check(outs, formats), reg.Close()); err != nil {
		return err
	}
	dir, err := tempDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg.DataDir, cfg.SecretsKeyFile = dir, ""
	jc, err := jobs.FromServer(cfg)
	if err != nil {
		return err
	}
	if err := isolate(cfg, &jc); err != nil {
		return err
	}
	js, err := jobs.New(nil, jc, c.logger)
	if err != nil {
		return err
	}
	l := jobs.Local{Target: t.Args.Path, Name: t.Name, Ref: t.Ref, Platform: t.Platform, Exclude: t.Exclude}
	if t.Vulns {
		l.Match = c.updater(cfg, nil).Once
	}
	result, err := js.Once(c.ctx, l)
	if err != nil {
		return err
	}
	var profiles []string
	for _, p := range t.Profile {
		profiles = append(profiles, strings.Split(p, ",")...)
	}
	for _, o := range outs {
		b, err := js.Report(c.ctx, result, nil, pqc.Context{}, o.Format, profiles...)
		if err == nil && o.Path == "" {
			_, err = c.Stdout.Write(b)
		} else if err == nil {
			err = output.WriteFile(o.Path, 0o644, func(w io.Writer) error { _, err := io.Copy(w, bytes.NewReader(b)); return err })
		}
		if err != nil {
			return fmt.Errorf("format %s: %w", o.Format, err)
		}
		if o.Path != "" {
			c.logger.Info("report written", "format", o.Format, "path", o.Path)
		}
	}
	if !t.Vulns {
		c.logger.Warn("the vulnerabilities were not looked for: --vulns downloads the public data about the ecosystems found")
	}
	return nil
}

// tryConfig loads only a configuration that was asked for. A chark-server.yml in the current
// directory is not used, as serve does: it may belong to what is scanned, and a configuration
// can start programs. The image names a file that is there only when it is mounted.
func (c *CLI) tryConfig() (*config.Server, error) {
	path := c.global.Config
	if path == "" {
		return config.DefaultServer(), nil
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) && path == os.Getenv("CHARK_SERVER_CONFIG") {
		return config.DefaultServer(), nil
	}
	return config.LoadServer(path)
}

// tempDir makes a directory for the scan. The image has no /tmp, only the one for the data.
func tempDir(data string) (string, error) {
	d, err := os.MkdirTemp("", "chark-try-")
	if err != nil {
		var other error
		if d, other = os.MkdirTemp(data, "try-"); other != nil {
			return "", fmt.Errorf("no directory for the temporary files: set TMPDIR to one: %w", err)
		}
	}
	return filepath.Abs(d)
}
