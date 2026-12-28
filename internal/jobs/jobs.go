// Package jobs runs the scans requested to the server. They wait in the database, where the
// workers of every server take them; a worker holds a scan with a lease that it keeps
// renewing, so the scans of a server that dies are taken by another.
package jobs

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/diff"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/extplugin"
	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/metrics"
	"github.com/joeg-ita/chark/internal/policy"
	"github.com/joeg-ita/chark/internal/secrets"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/unpack"
	"github.com/joeg-ita/chark/internal/vex"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/internal/webhook"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/plugins/report/native"
	"github.com/joeg-ita/chark/plugins/source/dir"
	"github.com/joeg-ita/chark/plugins/source/file"
)

// ErrFormat means that no active reporter writes the format.
var ErrFormat = errors.New("unknown report format")

// ErrProfile means that a report was asked for profiles that cannot be applied.
var ErrProfile = errors.New("post-quantum profiles")

// Config of the service.
type Config struct {
	DataDir             string
	MaxUpload, MaxTotal int64
	Workers, Queue      int
	Timeout             time.Duration
	Engine              *config.Config
	Git                 gitfetch.Config
	Registries          image.Config
	Secrets             *secrets.Box     // nil if git credentials are not available
	Metrics             *metrics.Metrics // can be nil
	Vulns               vulndb.DB        // nil if the vulnerabilities are not looked for
	NotifyBy            webhook.Config

	// Recheck compares the last scan of each target with the new vulnerability data, once
	// nothing has been loaded for Settle: an update loads many sources, one after the other.
	Recheck bool
	Settle  time.Duration

	// Lease is how long a scan stays with a worker that gives no sign of life.
	Lease time.Duration
	// Poll is how often a free worker looks at the queue, and a busy one renews the lease and
	// checks whether the scan was canceled.
	Poll time.Duration
	// Sweep is how often the scans and files left behind are looked for.
	Sweep time.Duration
	// Send is how often the messages for the webhooks are looked for.
	Send time.Duration
	// Grace is how long the scans can go on once the server is stopping.
	Grace time.Duration
}

// FromServer returns the configuration of the service from that of the server.
func FromServer(c *config.Server) (Config, error) {
	out := Config{
		DataDir: c.DataDir, MaxUpload: int64(c.Uploads.MaxSize), MaxTotal: int64(c.Uploads.MaxTotal),
		Workers: c.Scan.Workers, Queue: c.Scan.Queue, Timeout: c.Scan.Timeout, Engine: c.Engine(),
		Git: gitfetch.Config{Enabled: c.Git.Enabled, AllowedHosts: c.Git.AllowedHosts, PrivateHosts: c.Git.PrivateHosts,
			MaxSize: int64(c.Git.MaxSize)},
		Registries: image.Config{Enabled: c.Images.Enabled, AllowedHosts: c.Images.AllowedHosts, PrivateHosts: c.Images.PrivateHosts,
			MaxSize: int64(c.Images.MaxSize)},
		Lease: time.Minute, Poll: 2 * time.Second, Sweep: time.Minute, Send: 10 * time.Second, Grace: 20 * time.Second,
		NotifyBy: webhook.Config{Enabled: c.Webhooks.Enabled, AllowedHosts: c.Webhooks.AllowedHosts, PrivateHosts: c.Webhooks.PrivateHosts},
		Recheck:  c.VulnDB.Recheck, Settle: 10 * time.Minute,
	}
	if c.SecretsKeyFile != "" {
		box, err := secrets.Load(c.SecretsKeyFile)
		if err != nil {
			return out, err
		}
		out.Secrets = box
	}
	return out, nil
}

// Service accepts, runs and reports the scans.
type Service struct {
	Config
	Git      *gitfetch.Fetcher
	Images   *image.Fetcher
	Webhooks *webhook.Sender
	store    store.Store
	logger   *slog.Logger
	wake     chan struct{}
	stale    chan struct{} // the search index has something to do
	now      func() time.Time
}

// New creates the service and its directories.
func New(st store.Store, cfg Config, logger *slog.Logger) (*Service, error) {
	abs, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	cfg.DataDir = abs
	s := &Service{Config: cfg, Git: gitfetch.New(cfg.Git), Images: image.NewFetcher(cfg.Registries), Webhooks: webhook.New(cfg.NotifyBy), store: st, logger: logger, wake: make(chan struct{}, 1), stale: make(chan struct{}, 1), now: time.Now}
	for _, d := range []string{s.uploads(), s.work()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("data_dir: %w", err)
		}
	}
	return s, nil
}

func (s *Service) uploads() string { return filepath.Join(s.DataDir, "uploads") }
func (s *Service) work() string    { return filepath.Join(s.DataDir, "work") }

// Wake tells a free worker of this server that there is a new scan.
func (s *Service) Wake() { signal(s.wake) }

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Run works until the context ends. The scans in progress have some more time to finish,
// then they go back in the queue.
func (s *Service) Run(ctx context.Context) {
	scans, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	var wg sync.WaitGroup
	for range s.Workers {
		wg.Go(func() { s.worker(ctx, scans) })
	}
	wg.Go(func() { s.every(ctx, s.Sweep, nil, "looking for abandoned scans", s.sweep) })
	wg.Go(func() { s.every(ctx, s.Sweep, nil, "deleting old scans", s.expire) })
	if s.Vulns != nil && s.Recheck {
		wg.Go(func() { s.every(ctx, s.Sweep, nil, "checking the results again", s.recheck) })
	}
	if s.NotifyBy.Enabled {
		for range senders {
			wg.Go(func() { s.every(ctx, s.Send, nil, "sending to the webhooks", s.deliver) })
		}
	}
	wg.Go(func() { s.every(ctx, time.Hour, nil, "deleting the old deliveries", s.forget) })
	wg.Go(func() { s.every(ctx, s.Sweep, s.stale, "indexing the results", s.index) })
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	<-ctx.Done()
	select {
	case <-done:
	case <-time.After(s.Grace):
		stop()
		<-done
	}
}

// every calls fn now and then at each interval, or when wake (can be nil) says so.
func (s *Service) every(ctx context.Context, d time.Duration, wake <-chan struct{}, what string, fn func(context.Context) error) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error(what, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
		}
	}
}

// expire deletes the scans older than the retention of their project.
func (s *Service) expire(ctx context.Context) error {
	total := 0
	err := s.store.Tx(ctx, func(tx store.Store) error {
		gone, err := tx.DeleteOldScans(ctx, s.now())
		if err != nil {
			return err
		}
		for id, n := range gone {
			total += n
			if err := tx.AppendAudit(ctx, store.AuditEvent{At: s.now(), ActorKind: "system", ActorName: system, Action: "scan.expire",
				ObjectType: "project", ObjectID: id, ProjectID: id, Outcome: store.OutcomeSuccess, Details: map[string]string{"scans": strconv.Itoa(n)}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && total > 0 {
		s.Metrics.ScansExpired(total)
		s.logger.Info("old scans deleted", "scans", total)
	}
	return err
}

// worker takes one scan at a time. ctx stops taking them, scans interrupts them.
func (s *Service) worker(ctx, scans context.Context) {
	t := time.NewTicker(s.Poll)
	defer t.Stop()
	for ctx.Err() == nil {
		lease := rand.Text()
		sc, err := s.store.ClaimScan(ctx, lease, s.now().Add(s.Lease), s.now())
		if err == nil {
			s.Wake() // there may be more, for the other workers
			s.process(scans, sc)
			continue
		}
		if !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
			s.logger.Error("reading the queue of the scans", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-s.wake:
		}
	}
}

// Reasons why a scan is interrupted.
var (
	errCanceled = errors.New("canceled")
	errLost     = errors.New("the lease was lost")
	errStopping = errors.New("the server is stopping")
	errTimeout  = errors.New("timeout")
)

// process runs a scan and records how it ended.
func (s *Service) process(parent context.Context, sc store.Scan) {
	log := s.logger.With("scan", sc.ID, "project", sc.ProjectID)
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	go s.renew(ctx, sc.Lease, cancel)
	ended := "" // stays empty if the scan is left to another worker
	done := s.Metrics.ScanStarted(sc.Kind)
	defer func() { done(ended) }()

	start := s.now()
	log.Info("scan started", "kind", sc.Kind, "attempt", sc.Attempts)
	out, err := s.run(ctx, sc)
	cause := context.Cause(ctx)
	if parent.Err() != nil && !errors.Is(cause, errCanceled) && !errors.Is(cause, errLost) {
		cause = errStopping
	}
	switch {
	case err == nil:
	case errors.Is(cause, errCanceled):
		out = store.ScanOutcome{Status: store.Canceled}
	case errors.Is(err, errTimeout):
		out.Status, out.Error = store.Failed, "the scan took too long"
	default:
		out.Status, out.Error = store.Failed, message(err)
	}
	// The outcome must be saved even if the server is stopping.
	save, stop := context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
	defer stop()
	switch {
	case err != nil && errors.Is(cause, errLost):
		log.Warn("the scan was taken from this worker")
		return
	case err != nil && errors.Is(cause, errStopping):
		if rerr := s.store.ReleaseScan(save, sc.Lease, s.now()); rerr != nil {
			log.Error("putting the scan back in the queue", "error", rerr)
			return
		}
		log.Info("scan put back in the queue")
		return
	}
	if ferr := s.store.FinishScan(save, sc.Lease, out, s.now()); ferr != nil {
		// Its lease will expire and another worker will take it.
		log.Error("saving the outcome of the scan", "error", ferr)
		return
	}
	ended = string(out.Status)
	signal(s.stale)
	s.Discard(sc.Upload)
	log.Info("scan finished", "status", string(out.Status), "error", out.Error, "duration", s.now().Sub(start).Round(time.Millisecond))
}

// message is what the users see of an error.
func message(err error) string {
	m := strings.ToValidUTF8(strings.ReplaceAll(err.Error(), "\x00", ""), "?")
	if r := []rune(m); len(r) > 1000 {
		m = string(r[:1000]) + "…"
	}
	return m
}

// renew keeps the lease and interrupts the scan when it is canceled or lost.
func (s *Service) renew(ctx context.Context, lease string, cancel context.CancelCauseFunc) {
	t := time.NewTicker(s.Poll)
	defer t.Stop()
	until := time.Now().Add(s.Lease)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		stop, err := s.store.RenewScan(ctx, lease, s.now().Add(s.Lease))
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, store.ErrNotFound), err != nil && time.Now().After(until):
			cancel(errLost)
			return
		case err != nil:
			s.logger.Warn("renewing the lease of a scan", "error", err)
		case stop:
			cancel(errCanceled)
			return
		default:
			until = time.Now().Add(s.Lease)
		}
	}
}

// run does the work: it prepares the target in a directory of its own and scans it.
func (s *Service) run(ctx context.Context, sc store.Scan) (out store.ScanOutcome, err error) {
	defer func() {
		if p := recover(); p != nil {
			s.logger.Error("panic during a scan", "scan", sc.ID, "error", p, "stack", string(debug.Stack()))
			err = errors.New("internal error")
		}
	}()
	var opts api.ScanOptions
	if err := json.Unmarshal(sc.Options, &opts); err != nil {
		return out, err
	}
	timeout := s.Timeout
	if t := time.Duration(opts.TimeoutSeconds) * time.Second; t > 0 && t < timeout {
		timeout = t
	}
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errTimeout)
	defer cancel()
	defer func() {
		if err != nil && errors.Is(context.Cause(ctx), errTimeout) {
			err = errTimeout
		}
	}()

	p, err := s.store.Project(ctx, sc.ProjectID)
	if err != nil {
		return out, err
	}
	var settings api.ProjectSettings
	if err := json.Unmarshal(p.Settings, &settings); err != nil {
		return out, err
	}
	// The name of the lease is unique: sweep knows whose directory it is.
	work := filepath.Join(s.work(), sc.Lease)
	if err := os.Mkdir(work, 0o700); err != nil {
		return out, errors.New("the server cannot create its working directory")
	}
	defer func() {
		if rerr := os.RemoveAll(work); rerr != nil {
			s.logger.Error("removing a working directory", "error", rerr)
		}
	}()

	var eo engine.Options
	img, err := s.image(ctx, sc, opts.Platform, work)
	if err != nil {
		return out, hidePath(err, s.DataDir)
	}
	var warnings []string
	if img != nil {
		out.ImageDigest = img.Digest
		eo.Target, eo.Source, eo.Describe = filepath.Join(work, "tree"), dir.Name, func(scan *model.Scan) {
			img.Describe(scan)
			if sc.SHA256 != "" {
				scan.Metadata.Target.Hashes = map[string]string{"SHA-256": sc.SHA256}
			}
		}
	} else if eo.Target, eo.Source, warnings, err = s.prepare(ctx, sc, work, &out); err != nil {
		return out, hidePath(err, s.DataDir)
	}
	eo.TempDir, eo.Name, eo.Input = work, sc.Name, input(sc)
	if s.Vulns != nil {
		// Before reading the data: what is loaded meanwhile must look new.
		if out.VulnVersion, _, err = s.store.VulnVersion(ctx); err != nil {
			return out, err
		}
		m := &vulndb.Matcher{DB: s.Vulns, Now: s.now}
		if at := opts.AsOf; at != nil {
			m = &vulndb.Matcher{DB: s.Vulns.AsOf(*at), Now: func() time.Time { return *at }, AsOf: at}
		}
		eo.Match = m.Match
	}
	scan, err := s.scan(ctx, sc, settings, opts, eo)
	if err != nil {
		return out, hidePath(err, s.DataDir)
	}
	for _, w := range warnings {
		scan.Warn("", "", w)
	}
	docs, err := statements(ctx, s.store, sc.ProjectID)
	if err != nil {
		return out, err
	}
	vex.Apply(scan, docs)
	scan.Normalize() // it may have added warnings
	if v := summary(scan); v != nil {
		if out.Vulnerabilities, err = json.Marshal(v); err != nil {
			return out, err
		}
	}
	if s.Vulns != nil && opts.AsOf == nil {
		// Without the messages the scan is still good.
		if out.Deliveries, err = s.news(ctx, sc, scan); err != nil {
			s.logger.Error("comparing a scan with the previous one, for the webhooks", "scan", sc.ID, "error", err)
		}
	}
	out.Result, err = encode(scan)
	out.Status = store.Succeeded
	return out, err
}

// statements reads the VEX documents of a project.
func statements(ctx context.Context, st store.Store, projectID string) ([]vex.Named, error) {
	all, err := st.ListVEX(ctx, projectID)
	if err != nil {
		return nil, err
	}
	var out []vex.Named
	for _, d := range all {
		doc, err := vex.Parse(d.Data)
		if err != nil { // checked when it was saved
			return nil, fmt.Errorf("VEX document %s: %w", d.Name, err)
		}
		out = append(out, vex.Named{Name: d.Name, Document: doc})
	}
	return out, nil
}

// summary counts the vulnerabilities; nil if they were not looked for.
func summary(scan *model.Scan) *api.VulnSummary {
	db := scan.Metadata.VulnDB
	if db == nil {
		return nil
	}
	out := &api.VulnSummary{Unchecked: db.Unchecked}
	used := map[string]bool{}
	for _, c := range scan.Components {
		used[c.ID] = c.Scope != model.ScopeExcluded
	}
	count := map[string]*int{model.SeverityCritical: &out.Critical, model.SeverityHigh: &out.High, model.SeverityMedium: &out.Medium,
		model.SeverityLow: &out.Low, model.SeverityUnknown: &out.Unknown}
	for _, v := range scan.Vulnerabilities {
		in := slices.DeleteFunc(slices.Clone(v.Affects), func(a model.Affected) bool { return !used[a.Component] })
		if len(in) == 0 {
			continue
		}
		if !slices.ContainsFunc(in, func(a model.Affected) bool { return !a.Dismissed() }) {
			out.NotAffected++
			continue
		}
		*count[v.Severity]++
		if v.Exploited != nil {
			out.Exploited++
		}
	}
	return out
}

func input(sc store.Scan) string {
	switch sc.Kind {
	case store.KindGit:
		return sc.GitURL
	case store.KindImage:
		return sc.ImageRef
	}
	return sc.Name
}

// hidePath removes the paths of the server from an error shown to the users.
func hidePath(err error, dir string) error {
	if strings.Contains(err.Error(), dir) {
		return errors.New(strings.ReplaceAll(err.Error(), dir, "…"))
	}
	return err
}

// image writes the files of an image in the directory "tree"; nil if the target is not one.
func (s *Service) image(ctx context.Context, sc store.Scan, platform, work string) (img *image.Image, err error) {
	limit := int64(s.Engine.Scan.MaxTotalBytes)
	switch sc.Kind {
	case store.KindImage:
		ref, err := s.Images.Check(sc.ImageRef, platform)
		if err != nil {
			return nil, err
		}
		cred, err := s.credentialOf(ctx, sc.ProjectID, ref.Host)
		if err != nil {
			return nil, err
		}
		if img, err = s.Images.Fetch(ctx, sc.ImageRef, platform, (*image.Credential)(cred), filepath.Join(work, "image")); err != nil {
			return nil, err
		}
	case store.KindFile:
		var ok bool
		if img, ok, err = image.Open(ctx, filepath.Join(s.uploads(), sc.Upload), platform, work, limit); errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("the upload is no longer there")
		} else if err != nil || !ok {
			return nil, err
		}
	default:
		return nil, nil
	}
	defer img.Close()
	return img, img.Extract(ctx, filepath.Join(work, "tree"), limit)
}

// prepare puts the target in the working directory and returns what to scan.
func (s *Service) prepare(ctx context.Context, sc store.Scan, work string, out *store.ScanOutcome) (target, source string, warnings []string, err error) {
	switch sc.Kind {
	case store.KindGit:
		cred, err := s.credential(ctx, sc)
		if err != nil {
			return "", "", nil, err
		}
		target = filepath.Join(work, "tree")
		res, err := s.Git.Fetch(ctx, sc.GitURL, sc.GitRef, cred, filepath.Join(work, "git"), target)
		if err != nil {
			return "", "", nil, err
		}
		out.GitCommit = res.Commit
		return target, dir.Name, res.Warnings, nil

	case store.KindDirectory:
		f, err := os.Open(filepath.Join(s.uploads(), sc.Upload))
		if err != nil {
			return "", "", nil, errors.New("the upload is no longer there")
		}
		defer f.Close()
		target = filepath.Join(work, "tree")
		d, err := unpack.Open(target, int64(s.Engine.Scan.MaxTotalBytes), unpack.MaxFiles)
		if err != nil {
			return "", "", nil, err
		}
		defer d.Close()
		n, err := unpack.TarGz(ctx, f, d)
		if err != nil {
			return "", "", nil, fmt.Errorf("extracting the upload: %w", err)
		}
		if n > 0 {
			warnings = append(warnings, fmt.Sprintf("links and special files are ignored: %d", n))
		}
		return target, dir.Name, warnings, nil
	}
	// The plugins look at the name of the file: a link gives back the original one.
	upload := filepath.Join(s.uploads(), sc.Upload)
	if _, err := os.Stat(upload); err != nil {
		return "", "", nil, errors.New("the upload is no longer there")
	}
	d := filepath.Join(work, "file")
	if err := os.Mkdir(d, 0o700); err != nil {
		return "", "", nil, err
	}
	target = filepath.Join(d, sc.Name)
	return target, file.Name, nil, os.Symlink(upload, target)
}

// CredentialContext binds an encrypted token to its project and host.
func CredentialContext(projectID, host string) string { return "git " + projectID + " " + host }

func (s *Service) credential(ctx context.Context, sc store.Scan) (*gitfetch.Credential, error) {
	host, err := s.Git.Check(sc.GitURL, sc.GitRef)
	if err != nil {
		return nil, err
	}
	return s.credentialOf(ctx, sc.ProjectID, host)
}

// credentialOf returns the credential of a project for a git server or a registry; nil if it
// has none.
func (s *Service) credentialOf(ctx context.Context, projectID, host string) (*gitfetch.Credential, error) {
	c, err := s.store.GitCredential(ctx, projectID, host)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.Secrets == nil {
		return nil, errors.New("the project has a credential for this host, but the server has no secrets_key_file to read it")
	}
	token, err := s.Secrets.Open(c.Token, CredentialContext(c.ProjectID, c.Host))
	if err != nil {
		return nil, err
	}
	return &gitfetch.Credential{Username: c.Username, Token: token}, nil
}

// registry activates the plugins of the server without those disabled by the project.
func (s *Service) registry(disabled []string) (*plugin.Registry, error) {
	reg := app.NewPlugins()
	known := reg.Registered()
	for n, c := range s.Engine.Plugins {
		if _, ok := c[extplugin.Key]; ok {
			known = append(known, n)
		}
	}
	var sel app.Selection
	for _, n := range disabled { // a plugin may have been removed since then
		if slices.Contains(known, n) {
			sel.Disable = append(sel.Disable, n)
		}
	}
	if err := app.Activate(reg, s.Engine, sel, s.logger); err != nil {
		return nil, errors.Join(err, reg.Close())
	}
	return reg, nil
}

func (s *Service) scan(ctx context.Context, sc store.Scan, settings api.ProjectSettings, opts api.ScanOptions, eo engine.Options) (*model.Scan, error) {
	reg, err := s.registry(settings.DisabledPlugins)
	if err != nil {
		return nil, err
	}
	defer reg.Close()
	cfg := *s.Engine
	// Project and request can only lower the limits, whatever they contain.
	for _, d := range []*int{settings.MaxDepth, opts.MaxDepth} {
		if d != nil {
			cfg.Scan.MaxDepth = min(cfg.Scan.MaxDepth, *d)
		}
	}
	if m := opts.MaxFileSize; m > 0 {
		cfg.Scan.MaxFileSize = min(cfg.Scan.MaxFileSize, config.ByteSize(m))
	}
	cfg.Scan.Exclude = slices.Concat(cfg.Scan.Exclude, settings.Exclude, opts.Exclude)
	return app.NewEngine(reg, &cfg, s.logger.With("scan", sc.ID)).Run(ctx, eo)
}

func encode(scan *model.Scan) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if err := errors.Join(json.NewEncoder(gz).Encode(scan), gz.Close()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decode(result []byte) (*model.Scan, error) {
	gz, err := gzip.NewReader(bytes.NewReader(result))
	if err != nil {
		return nil, err
	}
	return native.Read(gz)
}

// Diff compares the results of two scans.
func (s *Service) Diff(from, to []byte, disabled []string) (*api.ScanDiff, error) {
	reg, err := s.registry(disabled)
	if err != nil {
		return nil, err
	}
	defer reg.Close()
	var scans [2]*model.Scan
	for i, b := range [][]byte{from, to} {
		if scans[i], err = decode(b); err != nil {
			return nil, err
		}
		if err := assess(reg, scans[i], nil); err != nil {
			return nil, err
		}
	}
	return diff.Compare(scans[0], scans[1]), nil
}

// Evaluate applies some policies to the result of a scan.
func (s *Service) Evaluate(ctx context.Context, result []byte, policies []policy.Policy) ([]policy.Violation, error) {
	scan, err := decode(result)
	if err != nil {
		return nil, err
	}
	return policy.Evaluate(ctx, scan, policies, s.now())
}

// assess applies the profiles for post-quantum cryptography that were asked for. A scan made
// before there were any gets the default ones.
func assess(reg *plugin.Registry, scan *model.Scan, profiles []string) error {
	if scan.PQC != nil && len(profiles) == 0 {
		return nil
	}
	for _, a := range plugin.Of[plugin.Analyzer](reg) {
		if p, ok := a.(interface {
			Assess(s *model.Scan, profiles []string) error
		}); ok {
			if err := p.Assess(scan, profiles); err != nil {
				return fmt.Errorf("%w: %w", ErrProfile, err)
			}
			return nil
		}
	}
	if len(profiles) > 0 {
		return fmt.Errorf("%w: the plugin that applies them is disabled", ErrProfile)
	}
	return nil
}

// Report converts the result of a scan to a format. The profiles for post-quantum cryptography
// replace those of the scan, if there are any.
func (s *Service) Report(ctx context.Context, result []byte, disabled []string, format string, profiles ...string) ([]byte, error) {
	reg, err := s.registry(disabled)
	if err != nil {
		return nil, err
	}
	defer reg.Close()
	for _, r := range plugin.Of[plugin.Reporter](reg) {
		if !slices.Contains(r.Formats(), format) {
			continue
		}
		scan, err := decode(result)
		if err != nil {
			return nil, err
		}
		if err := assess(reg, scan, profiles); err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		err = r.Write(ctx, scan, format, &buf)
		return buf.Bytes(), err
	}
	return nil, ErrFormat
}

// sweep handles what a server that died left behind.
func (s *Service) sweep(ctx context.Context) error {
	n, err := s.store.ExpireScans(ctx, s.now())
	if err != nil {
		return err
	}
	if n > 0 {
		s.logger.Warn("scans taken from a worker that gave no sign of life", "scans", n)
		s.Wake()
	}
	// The files are listed before the scans: a scan taken meanwhile has a newer directory,
	// which is not in the list.
	uploads, err := os.ReadDir(s.uploads())
	if err != nil {
		return err
	}
	works, err := os.ReadDir(s.work())
	if err != nil {
		return err
	}
	active, err := s.store.ActiveScans(ctx)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, sc := range active {
		used[sc.Upload], used[sc.Lease] = true, true
	}
	var errs []error
	for _, e := range uploads {
		// An upload in progress is not in the database, but it is being written.
		if i, err := e.Info(); err == nil && !used[e.Name()] && time.Since(i.ModTime()) > time.Hour {
			errs = append(errs, os.Remove(filepath.Join(s.uploads(), e.Name())))
		}
	}
	for _, e := range works {
		if !used[e.Name()] {
			errs = append(errs, os.RemoveAll(filepath.Join(s.work(), e.Name())))
		}
	}
	return errors.Join(errs...)
}

// Errors of an upload.
var (
	ErrUploadTooLarge = errors.New("the upload is over the size limit")
	ErrStorageFull    = errors.New("no space for more uploads: try again later")
	ErrInterrupted    = errors.New("the upload was interrupted")
)

// Upload is a file received.
type Upload struct {
	Name   string // in the uploads directory
	SHA256 string
	Size   int64
}

// Discard deletes an upload; "" is ignored.
func (s *Service) Discard(name string) {
	if name == "" {
		return
	}
	if err := os.Remove(filepath.Join(s.uploads(), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.logger.Error("deleting an upload", "error", err)
	}
}

// checkSpace says whether the uploads, of every server, can grow.
func (s *Service) checkSpace() error {
	es, err := os.ReadDir(s.uploads())
	if err != nil {
		return err
	}
	var total int64
	for _, e := range es {
		if i, err := e.Info(); err == nil {
			total += i.Size()
		}
	}
	if total >= s.MaxTotal {
		return ErrStorageFull
	}
	return nil
}

// spaceEvery is how many bytes are written between two checks of the space.
const spaceEvery = 16 << 20

// Receive writes an upload to the disk. On an error nothing is left.
func (s *Service) Receive(r io.Reader) (up Upload, err error) {
	f, err := os.OpenFile(filepath.Join(s.uploads(), rand.Text()), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return up, err
	}
	up.Name = filepath.Base(f.Name())
	defer func() {
		if err = errors.Join(err, f.Close()); err != nil {
			s.Discard(up.Name)
			up = Upload{}
		}
	}()
	h := sha256.New()
	src := readError{r: r}
	for {
		if err := s.checkSpace(); err != nil {
			return up, err
		}
		n, err := io.CopyN(io.MultiWriter(f, h), &src, spaceEvery)
		if up.Size += n; up.Size > s.MaxUpload {
			return up, ErrUploadTooLarge
		}
		switch {
		case src.err != nil:
			return up, fmt.Errorf("%w: %w", ErrInterrupted, src.err)
		case err == io.EOF:
			up.SHA256 = hex.EncodeToString(h.Sum(nil))
			return up, nil
		case err != nil:
			return up, err
		}
	}
}

// readError tells the errors of the client from those of the disk.
type readError struct {
	r   io.Reader
	err error
}

func (e *readError) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.err = err
	}
	return n, err
}
