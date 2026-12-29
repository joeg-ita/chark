package cli

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/internal/glob"
	"github.com/joeg-ita/chark/pkg/api"
)

// OutputFlags choose the reports.
type OutputFlags struct {
	Format  []string `short:"f" long:"format" value-name:"FORMAT[=FILE]" description:"output format, repeatable; =FILE writes to a file instead of stdout"`
	Output  string   `short:"o" long:"output" value-name:"DIR" description:"directory for the relative FILEs of --format"`
	Profile []string `long:"profile" value-name:"ID" description:"profile for post-quantum cryptography, repeatable or separated by commas: nist-ir8547, cnsa2, eu-pqc-roadmap, eu-pqc-high-risk, bsi-tr-02102 or one of the server (default: those of the server)"`
	Policy  bool     `long:"policy" description:"apply the policies of the project, and exit with 1 if one denies the scan"`
	FailOn  string   `long:"fail-on" choice:"critical" choice:"high" choice:"medium" choice:"low" choice:"unknown" choice:"kev" description:"exit with 1 if there are vulnerabilities at least this severe; kev: known to be exploited. Development dependencies do not count"`
	// AllowUnchecked accepts a result that is not complete.
	AllowUnchecked bool `long:"allow-unchecked" description:"with --fail-on: only warn about what could not be checked for vulnerabilities, instead of exiting with 2"`
}

type scanCmd struct {
	cli           *CLI
	defaultFormat string

	OutputFlags
	Target   string        `short:"t" long:"target" value-name:"SLUG" description:"target of the project the scan belongs to, added if missing (default: from the name or the URL); without a path its repository is scanned" env:"CHARK_TARGET"`
	Ref      string        `long:"ref" value-name:"REF" description:"branch, tag or commit of a git repository (default: that of the target, or the main branch)"`
	MaxDepth *int          `long:"max-depth" value-name:"N" description:"maximum nesting of archives (default: that of the server)"`
	Exclude  []string      `long:"exclude" value-name:"GLOB" description:"paths not to scan, in addition to those configured (repeatable)"`
	Timeout  time.Duration `long:"timeout" value-name:"DURATION" description:"longest duration of the scan, e.g. 5m (default: that of the server)"`
	AsOf     string        `long:"as-of" value-name:"DATE" description:"look for the vulnerabilities that the server knew then: 2026-12-31 (the end of that day, UTC) or 2026-12-31T12:00:00Z"`
	Platform string        `long:"platform" value-name:"OS/ARCH" description:"which one of an image that has many, e.g. linux/arm64 (default: linux/amd64)"`
	NoWait   bool          `long:"no-wait" description:"write the ID of the scan and do not wait for it"`
	Args     struct {
		Path string `positional-arg-name:"path" description:"directory, artifact, archive, https URL of a git repository or docker://IMAGE of a registry"`
	} `positional-args:"yes"`
}

// parseAsOf reads a date, which is its end, or a time. Today is now.
func parseAsOf(s string, now time.Time) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		if t, err = time.Parse(time.DateOnly, s); err != nil {
			return nil, fmt.Errorf("--as-of %q is not a date like 2026-12-31, nor a time like 2026-12-31T12:00:00Z", s)
		}
		if end := t.Add(24*time.Hour - time.Second); t.After(now) || end.Before(now) {
			t = end
		} else {
			t = now.UTC()
		}
	}
	if t.After(now) {
		return nil, errors.New("--as-of is in the future")
	}
	return &t, nil
}

// Execute implements flags.Commander.
func (s *scanCmd) Execute([]string) error {
	c := s.cli
	outs, err := parseFormats(s.Format, s.defaultFormat, s.Output)
	if err != nil {
		return err
	}
	if s.Args.Path == "" && s.Target == "" {
		return errors.New("nothing to scan: give a path, a URL, or --target for the repository of a target")
	}
	image, isImage := strings.CutPrefix(s.Args.Path, "docker://")
	isGit := !isImage && (s.Args.Path == "" || strings.Contains(s.Args.Path, "://"))
	if s.Ref != "" && !isGit {
		return errors.New("--ref is only for git repositories")
	}
	if s.AllowUnchecked && s.FailOn == "" {
		return errAllowUnchecked
	}
	if s.NoWait && (len(s.Format)+len(s.Profile) > 0 || s.FailOn != "" || s.Policy) {
		return errors.New("--no-wait writes no reports and checks nothing: use chark report once the scan has finished")
	}
	asOf, err := parseAsOf(s.AsOf, time.Now())
	if err != nil {
		return err
	}
	cl, cfg, err := c.connect()
	if err != nil {
		return err
	}
	project, err := c.project(cl, cfg)
	if err != nil {
		return err
	}
	if err := c.checkFormats(cl, outs); err != nil {
		return err
	}
	opts := &api.ScanOptions{AsOf: asOf, Platform: s.Platform, Exclude: s.Exclude, MaxDepth: s.MaxDepth, TimeoutSeconds: int64((s.Timeout + time.Second - 1) / time.Second)}
	var sc api.Scan
	ctx, done := lingering(c.ctx, interruptGrace)
	defer done()
	switch {
	case isImage:
		opts.Exclude = slices.Concat(cfg.Exclude, s.Exclude)
		err = cl.Do(ctx, "POST", client.Path("projects", project, "scans"), api.GitScanRequest{Target: s.Target, Image: &api.ImageRef{Ref: image}, Options: opts}, &sc)
	case isGit:
		opts.Exclude = slices.Concat(cfg.Exclude, s.Exclude)
		err = cl.Do(ctx, "POST", client.Path("projects", project, "scans"),
			api.GitScanRequest{Target: s.Target, Git: &api.GitRepo{URL: s.Args.Path, Ref: s.Ref}, Options: opts}, &sc)
	default:
		sc, err = c.upload(ctx, cl, project, s.Target, s.Args.Path, slices.Concat(cfg.Exclude, s.Exclude), opts)
	}
	if err != nil && c.ctx.Err() != nil {
		return fmt.Errorf("interrupted while requesting the scan: %w", err)
	}
	if err != nil {
		return err
	}
	if s.NoWait && c.ctx.Err() == nil { // an interrupted one is canceled by wait
		return c.show(sc, nil, [][]string{{sc.ID}})
	}
	c.logger.Info("scan requested", "id", sc.ID, "target", sc.Target)
	if sc, err = c.wait(cl, project, sc); err != nil {
		return err
	}
	c.logWarnings(cl, project, sc.ID)
	err = c.writeReports(cl, project, sc.ID, outs, s.Profile)
	c.logScan(sc)
	if err != nil {
		return err
	}
	return c.gates(s.OutputFlags, sc)
}

// logScan says which scan it was, to find it again. stdout has only the report, that a
// program may read.
func (c *CLI) logScan(sc api.Scan) {
	if !c.global.Quiet && c.global.LogFormat != "json" {
		fmt.Fprintf(c.Stderr, "scan %s · target %s\n", printable(sc.ID), printable(sc.Target))
	}
}

// gates applies --fail-on and --policy. A violation wins over what could not be checked.
func (c *CLI) gates(o OutputFlags, sc api.Scan) error {
	err := c.failOn(o.FailOn, o.AllowUnchecked, sc)
	if !o.Policy {
		return err
	}
	perr := c.policyCheck(sc.ID, c.Stderr) // stdout has the report
	var violation exitCode
	switch {
	case err == nil:
		return perr
	case perr == nil:
		return err
	case errors.As(err, &violation) || errors.As(perr, &violation):
		return exitCode{ExitPolicy, fmt.Errorf("%w; %w", err, perr)}
	}
	return fmt.Errorf("%w; %w", err, perr)
}

var errAllowUnchecked = errors.New("--allow-unchecked is only for --fail-on")

// failOn applies --fail-on. What was not checked is an error, unless it is allowed: it must not
// look like a pass.
func (c *CLI) failOn(threshold string, allow bool, sc api.Scan) error {
	if threshold == "" {
		return nil
	}
	v := sc.Vulnerabilities
	if v == nil {
		return fmt.Errorf("--fail-on: scan %s did not look for vulnerabilities: scan again", sc.ID)
	}
	kev := threshold == "kev"
	n, what := v.Exploited, "known to be exploited"
	if !kev {
		n, what = 0, "with severity "+threshold+" or higher"
		if threshold == "unknown" {
			what = "of any severity"
		}
		for _, l := range []struct {
			name  string
			count int
		}{{"critical", v.Critical}, {"high", v.High}, {"medium", v.Medium}, {"low", v.Low}, {"unknown", v.Unknown}} {
			n += l.count
			if l.name == threshold {
				break
			}
		}
	}
	if n > 0 {
		return exitCode{ExitPolicy, fmt.Errorf("--fail-on %s: %d vulnerabilities %s", threshold, n, what)}
	}
	if err := unchecked(v, kev); err != nil && !allow {
		return fmt.Errorf("%w; --allow-unchecked accepts it", err)
	} else if err != nil {
		c.logger.Warn(err.Error())
	}
	if v.Unknown > 0 && !kev {
		c.logger.Warn("vulnerabilities with unknown severity do not reach the threshold of --fail-on", "count", v.Unknown)
	}
	return nil
}

// unchecked says what of a scan was not compared with the vulnerabilities; nil if all was.
func unchecked(v *api.VulnSummary, kev bool) error {
	if missing := slices.DeleteFunc(slices.Clone(v.Unchecked), func(u string) bool { return u == "kev" && !kev }); len(missing) > 0 {
		return fmt.Errorf("--fail-on: the server has no vulnerability data for %s: run chark-server vulndb update and scan again or, for the libraries that chark does not know (see the warnings of the scan), exclude their files or disable their plugin", strings.Join(missing, ", "))
	}
	switch {
	case v.UncheckedComponents > 0:
		return fmt.Errorf("--fail-on: %d components were not checked for vulnerabilities, because their exact name or version is not known: scan a lock file or the built artifact, that have the versions", v.UncheckedComponents)
	case v.NoneChecked:
		return errors.New("--fail-on: no component to check for vulnerabilities was found: scan a lock file or the built artifact")
	}
	return nil
}

// interruptGrace is how long an interrupted command still waits for the server.
const interruptGrace = 10 * time.Second

// lingering returns a context that ends some time after ctx. The request that creates a scan
// uses it: if it stopped at once, the scan could go on without anyone knowing its ID.
func lingering(ctx context.Context, grace time.Duration) (context.Context, func()) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(grace, cancel) })
	return out, func() { stop(); cancel() }
}

// untilDone stops sending a file when the command is interrupted: the server refuses a part of it.
type untilDone struct {
	ctx context.Context
	w   io.Writer
}

func (u untilDone) Write(p []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.w.Write(p)
}

// upload sends a file as it is, or a directory as a tar.gz.
func (c *CLI) upload(ctx context.Context, cl *client.Client, project, target, path string, exclude []string, opts *api.ScanOptions) (sc api.Scan, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return sc, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return sc, err
	}
	in := api.UploadScanRequest{Target: target, Name: filepath.Base(abs), Kind: "file", Options: opts}
	switch {
	case st.IsDir():
		in.Kind, opts.Exclude = "directory", exclude // it also applies inside the archives
		if in.Name == string(filepath.Separator) {
			in.Name = "root"
		}
		send := func(level int) (api.Scan, error) {
			return cl.Upload(ctx, project, in, func(w io.Writer) error { return pack(c.ctx, w, abs, exclude, level, c.logger) })
		}
		// On the same machine compressing costs more than it saves, but it takes less space.
		if cl.Local() && smaller(c.ctx, abs, exclude, maxPlain) {
			sc, err := send(gzip.NoCompression)
			if !client.HasCode(err, api.CodeTooLarge) && !client.HasCode(err, api.CodeStorageFull) {
				return sc, err
			}
		}
		return send(gzip.BestSpeed)
	case !st.Mode().IsRegular():
		return sc, fmt.Errorf("%s is neither a file nor a directory", path)
	}
	return cl.Upload(ctx, project, in, func(w io.Writer) error {
		f, err := os.Open(abs)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(untilDone{c.ctx, w}, f)
		return err
	})
}

// maxPlain is how large a directory can be to be sent without compression.
const maxPlain = 512 << 20

// smaller reports whether the files of a directory are at most limit bytes.
func smaller(ctx context.Context, dir string, exclude []string, limit int64) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case p == ".":
			return err
		case glob.Match(exclude, p) && d.IsDir():
			return fs.SkipDir
		case err != nil || !d.Type().IsRegular() || glob.Match(exclude, p):
			return nil // pack says what cannot be read
		}
		if st, err := d.Info(); err == nil {
			limit -= st.Size()
		}
		if limit < 0 {
			return errors.New("larger")
		}
		return nil
	})
	return err == nil
}

// pack writes a directory as a tar.gz. Links are not followed: they may lead outside of it.
func pack(ctx context.Context, w io.Writer, dir string, exclude []string, level int, log *slog.Logger) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	gz, _ := gzip.NewWriterLevel(w, level) // the level is valid
	tw := tar.NewWriter(gz)
	skipped := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case p == ".":
			return err
		case glob.Match(exclude, p):
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case err != nil:
			log.Warn("not sent", "path", p, "error", err)
			return nil
		case d.IsDir():
			return nil
		case !d.Type().IsRegular() || !fs.ValidPath(p): // ValidPath also refuses names that are not UTF-8
			skipped++
			return nil
		}
		f, err := root.Open(p)
		if err != nil {
			log.Warn("not sent", "path", p, "error", err)
			return nil
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: int64(st.Mode().Perm()), Size: st.Size()}); err != nil {
			return err
		}
		n, err := io.Copy(untilDone{ctx, tw}, io.LimitReader(f, st.Size()))
		if err == nil && n < st.Size() {
			err = errors.New("the file changed while it was being read")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		return nil
	})
	if skipped > 0 {
		log.Info("links and special files are not sent", "count", skipped)
	}
	if err != nil {
		return err
	}
	return errors.Join(tw.Close(), gz.Close())
}

const (
	pollMin = 100 * time.Millisecond
	pollMax = 3 * time.Second
	// maxFailures is how many times in a row the server may not answer while waiting.
	maxFailures = 5
)

// wait follows a scan until it succeeds. Ctrl-C cancels the scan too.
func (c *CLI) wait(cl *client.Client, project string, sc api.Scan) (api.Scan, error) {
	path := client.Path("projects", project, "scans", sc.ID)
	failures := 0
	start := time.Now()
	// The pause is a part of the time already waited: what is lost at the end is little.
	for sc.FinishedAt == nil {
		pause := min(max(pollMin, time.Since(start)/10), pollMax)
		select {
		case <-c.ctx.Done():
			ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), interruptGrace)
			defer cancel()
			if err := cl.Do(ctx, "POST", path+"/cancel", nil, nil); err != nil {
				return sc, fmt.Errorf("interrupted, but scan %s was not canceled: %w", sc.ID, err)
			}
			return sc, fmt.Errorf("interrupted: scan %s was canceled", sc.ID)
		case <-time.After(pause):
		}
		var next api.Scan
		err := cl.Do(c.ctx, "GET", path, nil, &next)
		var answer *client.Error
		switch {
		case err == nil:
			sc, failures = next, 0
		case c.ctx.Err() != nil: // handled above
		case errors.As(err, &answer) && answer.Status < 500:
			return sc, err
		default:
			if failures++; failures >= maxFailures {
				return sc, fmt.Errorf("waiting for scan %s: %w", sc.ID, err)
			}
			c.logger.Warn("the server does not answer, trying again", "error", err)
		}
	}
	switch sc.Status {
	case "succeeded":
		return sc, nil
	case "failed":
		return sc, fmt.Errorf("scan %s failed: %s", sc.ID, printable(sc.Error))
	}
	return sc, fmt.Errorf("scan %s was %s", sc.ID, sc.Status)
}

// logWarnings shows what the scan could not read or check: how much, or all with -v. What was
// not checked must never look like what is fine.
func (c *CLI) logWarnings(cl *client.Client, project, id string) {
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(cl.Download(c.ctx, reportPath(project, id, "chark-json"), pw)) }()
	defer pr.Close()
	var doc struct {
		Metadata struct {
			Warnings []struct{ Plugin, Location, Message string }
		}
	}
	if err := json.NewDecoder(pr).Decode(&doc); err != nil {
		c.logger.Warn("reading the warnings of the scan", "error", err)
		return
	}
	n := len(doc.Metadata.Warnings)
	if n > 0 && len(c.global.Verbose) == 0 {
		c.logger.Warn("something could not be read or checked: scan with -v, or see the HTML report", "warnings", n)
	}
	for _, w := range doc.Metadata.Warnings {
		c.logger.Info("warning", "plugin", w.Plugin, "location", w.Location, "message", w.Message)
	}
}

type reportCmd struct {
	cli *CLI
	OutputFlags
	Args struct {
		Scan string `positional-arg-name:"scan-id" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (r *reportCmd) Execute([]string) error {
	c := r.cli
	outs, err := parseFormats(r.Format, "table", r.Output)
	if err != nil {
		return err
	}
	cl, cfg, err := c.connect()
	if err != nil {
		return err
	}
	project, err := c.project(cl, cfg)
	if err != nil {
		return err
	}
	if r.AllowUnchecked && r.FailOn == "" {
		return errAllowUnchecked
	}
	if err := c.checkFormats(cl, outs); err != nil {
		return err
	}
	if err := c.writeReports(cl, project, r.Args.Scan, outs, r.Profile); err != nil || r.FailOn == "" && !r.Policy {
		return err
	}
	var sc api.Scan
	if err := cl.Do(c.ctx, "GET", client.Path("projects", project, "scans", r.Args.Scan), nil, &sc); err != nil {
		return err
	}
	return c.gates(r.OutputFlags, sc)
}

func reportPath(project, id, format string) string {
	return client.Path("projects", project, "scans", id, "reports", format)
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

// checkFormats fails before the scan if the server does not write a format.
func (c *CLI) checkFormats(cl *client.Client, outs []output) error {
	var l api.PluginList
	if err := cl.Do(c.ctx, "GET", client.Path("plugins"), nil, &l); err != nil {
		return err
	}
	var all []string
	for _, p := range l.Items {
		if p.Active {
			all = append(all, p.Formats...)
		}
	}
	slices.Sort(all)
	for _, o := range outs {
		if !slices.Contains(all, o.format) {
			return fmt.Errorf("unknown format %q (available: %s)", o.format, strings.Join(all, ", "))
		}
	}
	return nil
}

func (c *CLI) writeReports(cl *client.Client, project, id string, outs []output, profiles []string) error {
	query := ""
	if len(profiles) > 0 {
		query = "?profile=" + url.QueryEscape(strings.Join(profiles, ","))
	}
	for _, o := range outs {
		get := func(w io.Writer) error { return cl.Download(c.ctx, reportPath(project, id, o.format)+query, w) }
		if o.path == "" {
			if err := get(c.Stdout); err != nil {
				return fmt.Errorf("format %s: %w", o.format, err)
			}
			continue
		}
		if err := writeFile(o.path, 0o644, get); err != nil {
			return fmt.Errorf("format %s: %w", o.format, err)
		}
		c.logger.Info("report written", "format", o.format, "path", o.path)
	}
	return nil
}

// writeFile writes to a temporary name and then renames, so a failure never leaves a
// truncated file.
func writeFile(path string, mode fs.FileMode, fn func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".chark-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := errors.Join(fn(tmp), tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
