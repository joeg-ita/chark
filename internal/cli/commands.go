package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/plugins/report/native"
)

// OutputFlags choose the reports.
type OutputFlags struct {
	Format []string `short:"f" long:"format" value-name:"FORMAT[=FILE]" description:"output format, repeatable; =FILE writes to a file instead of stdout"`
	Output string   `short:"o" long:"output" value-name:"DIR" description:"directory for the relative FILEs of --format"`
}

type scanCmd struct {
	cli           *CLI
	defaultFormat string

	PluginFlags
	OutputFlags
	Source      string   `long:"source" value-name:"PLUGIN" description:"source to open the target with (default: automatic)"`
	Parallelism int      `long:"parallelism" value-name:"N" description:"files analyzed at once (default: scan.parallelism, 0 = CPUs)"`
	MaxDepth    *int     `long:"max-depth" value-name:"N" description:"maximum nesting of archives (default: scan.max_depth)"`
	Exclude     []string `long:"exclude" value-name:"GLOB" description:"paths not to visit, in addition to scan.exclude (repeatable)"`
	Args        struct {
		Target string `positional-arg-name:"target" description:"directory, artifact or archive" required:"yes"`
	} `positional-args:"yes"`
}

func (s *scanCmd) Execute([]string) error {
	c := s.cli
	cfg, reg, err := c.setup(s.PluginFlags)
	if err != nil {
		return err
	}
	defer reg.Close()
	if s.Parallelism > 0 {
		cfg.Scan.Parallelism = s.Parallelism
	}
	if s.MaxDepth != nil {
		cfg.Scan.MaxDepth = *s.MaxDepth
	}
	cfg.Scan.Exclude = append(cfg.Scan.Exclude, s.Exclude...)
	outs, err := parseFormats(s.Format, s.defaultFormat, s.Output)
	if err != nil {
		return err
	}
	if err := checkFormats(reg, outs); err != nil {
		return err
	}
	eng := app.NewEngine(reg, cfg, c.logger)
	scan, err := eng.Run(c.ctx, engine.Options{Target: s.Args.Target, Source: s.Source})
	if err != nil {
		return err
	}
	for _, w := range scan.Metadata.Warnings {
		c.logger.Info("warning", "plugin", w.Plugin, "location", w.Location, "message", w.Message)
	}
	return c.writeReports(reg, scan, outs)
}

type reportCmd struct {
	cli *CLI
	PluginFlags
	OutputFlags
	Args struct {
		Scan string `positional-arg-name:"scan.json" description:"chark-json file" required:"yes"`
	} `positional-args:"yes"`
}

func (r *reportCmd) Execute([]string) error {
	c := r.cli
	_, reg, err := c.setup(r.PluginFlags)
	if err != nil {
		return err
	}
	defer reg.Close()
	outs, err := parseFormats(r.Format, "table", r.Output)
	if err != nil {
		return err
	}
	if err := checkFormats(reg, outs); err != nil {
		return err
	}
	f, err := os.Open(r.Args.Scan)
	if err != nil {
		return err
	}
	defer f.Close()
	scan, err := native.Read(f)
	if err != nil {
		return err
	}
	return c.writeReports(reg, scan, outs)
}

type output struct{ format, path string }

// parseFormats reads "-f fmt" and "-f fmt=file". At most one format can go to stdout.
func parseFormats(specs []string, def, dir string) ([]output, error) {
	if len(specs) == 0 {
		specs = []string{def}
	}
	var outs []output
	stdout := 0
	for _, s := range specs {
		for _, part := range strings.Split(s, ",") {
			f, p, _ := strings.Cut(strings.TrimSpace(part), "=")
			if f == "" {
				return nil, fmt.Errorf("empty format in %q", s)
			}
			if p == "" || p == "-" {
				stdout++
				p = ""
			} else if dir != "" && !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			outs = append(outs, output{format: f, path: p})
		}
	}
	if stdout > 1 {
		return nil, errors.New("only one format can be written to stdout: give the others a file (-f FORMAT=FILE)")
	}
	return outs, nil
}

func reporterFor(reg *plugin.Registry, format string) (plugin.Reporter, bool) {
	for _, r := range plugin.Of[plugin.Reporter](reg) {
		if slices.Contains(r.Formats(), format) {
			return r, true
		}
	}
	return nil, false
}

// checkFormats fails before the scan if a format has no active reporter.
func checkFormats(reg *plugin.Registry, outs []output) error {
	for _, o := range outs {
		if _, ok := reporterFor(reg, o.format); !ok {
			var all []string
			for _, r := range plugin.Of[plugin.Reporter](reg) {
				all = append(all, r.Formats()...)
			}
			slices.Sort(all)
			return fmt.Errorf("unknown format %q (available: %s)", o.format, strings.Join(all, ", "))
		}
	}
	return nil
}

// writeReports writes every output; files are written to a temporary name and renamed, so a
// failed run never leaves a truncated report.
func (c *CLI) writeReports(reg *plugin.Registry, scan *model.Scan, outs []output) error {
	for _, o := range outs {
		r, _ := reporterFor(reg, o.format)
		if o.path == "" {
			if err := r.Write(c.ctx, scan, o.format, c.Stdout); err != nil {
				return fmt.Errorf("format %s: %w", o.format, err)
			}
			continue
		}
		if err := writeFile(o.path, func(f *os.File) error { return r.Write(c.ctx, scan, o.format, f) }); err != nil {
			return fmt.Errorf("format %s: %w", o.format, err)
		}
		c.logger.Info("report written", "format", o.format, "path", o.path)
	}
	return nil
}

func writeFile(path string, fn func(*os.File) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".chark-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := fn(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

type pluginListCmd struct {
	cli *CLI
	PluginFlags
}

func (p *pluginListCmd) Execute([]string) error {
	c := p.cli
	_, reg, err := c.setup(p.PluginFlags)
	if err != nil {
		return err
	}
	defer reg.Close()
	tw := tabwriter.NewWriter(c.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKINDS\tACTIVE\tFORMATS\tDESCRIPTION")
	for _, n := range reg.Registered() {
		info, _ := reg.Info(n)
		kinds, active, formats := "-", "no", ""
		if pl, ok := reg.Get(n); ok {
			active = "yes"
			kinds = strings.Join(plugin.Kinds(pl), ",")
			if r, ok := pl.(plugin.Reporter); ok {
				formats = strings.Join(r.Formats(), ",")
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", n, kinds, active, formats, info.Description)
	}
	return tw.Flush()
}

type configInitCmd struct {
	cli   *CLI
	Force bool `long:"force" description:"overwrite an existing file"`
	Args  struct {
		Path string `positional-arg-name:"path" description:"file to write (default ./chark.yml)"`
	} `positional-args:"yes"`
}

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
	if _, err := f.WriteString(config.Sample); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintln(i.cli.Stdout, "written", path)
	return nil
}

type configValidateCmd struct {
	cli *CLI
	PluginFlags
}

func (v *configValidateCmd) Execute([]string) error {
	cfg, reg, err := v.cli.setup(v.PluginFlags)
	if err != nil {
		return err
	}
	defer reg.Close()
	src := cfg.Path
	if src == "" {
		src = "defaults (no chark.yml found)"
	}
	fmt.Fprintf(v.cli.Stdout, "configuration ok: %s\nactive plugins: %s\n", src, strings.Join(reg.Active(), ", "))
	return nil
}

type versionCmd struct{ cli *CLI }

func (v *versionCmd) Execute([]string) error {
	out := "chark " + version.Version
	if version.Commit != "" {
		out += " (" + version.Commit + ")"
	}
	fmt.Fprintln(v.cli.Stdout, out)
	return nil
}
