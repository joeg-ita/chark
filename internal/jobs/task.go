package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/extplugin"
	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/unpack"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/plugins/source/dir"
	"github.com/joeg-ita/chark/plugins/source/file"
)

// task is the part of a scan that reads what the users sent. It has all it needs, so that it can
// be done by another process, which knows neither the database nor the secrets of the server.
type task struct {
	Kind, Name, Input, SHA256 string
	Upload                    string // path of the file
	InPlace                   bool   // Upload is a directory, to read where it is
	Work                      string // directory of its own
	DataDir                   string // hidden in the errors
	GitURL, GitRef            string
	ImageRef, Platform        string
	Credential                *gitfetch.Credential // for this git server or registry only
	Git                       gitfetch.Config
	Registries                image.Config
	Engine                    config.Config
	Disabled                  []string // plugins
	MaxMemory                 int64
	maxMessage                int // of the process, for who reads them
}

// findings are what a task found. Commit and Digest are there also if it failed later.
type findings struct {
	Scan           *model.Scan
	Commit, Digest string
}

// matcher adds the vulnerabilities to a scan.
type matcher = func(context.Context, *model.Scan) error

func (s *Service) task(sc store.Scan, settings api.ProjectSettings, opts api.ScanOptions, work string) *task {
	t := &task{Kind: sc.Kind, Name: sc.Name, Input: input(sc), SHA256: sc.SHA256, Work: work, DataDir: s.DataDir,
		GitURL: sc.GitURL, GitRef: sc.GitRef, ImageRef: sc.ImageRef, Platform: opts.Platform, Git: s.Config.Git, Registries: s.Registries,
		Engine: *s.Engine, Disabled: settings.DisabledPlugins, MaxMemory: s.MaxMemory, maxMessage: s.maxMessage}
	if sc.Upload != "" {
		t.Upload = filepath.Join(s.uploads(), sc.Upload)
	}
	// Project and request can only lower the limits, whatever they contain.
	limits := &t.Engine.Scan
	for _, d := range []*int{settings.MaxDepth, opts.MaxDepth} {
		if d != nil {
			limits.MaxDepth = min(limits.MaxDepth, *d)
		}
	}
	if m := opts.MaxFileSize; m > 0 {
		limits.MaxFileSize = min(limits.MaxFileSize, config.ByteSize(m))
	}
	limits.Exclude = slices.Concat(limits.Exclude, settings.Exclude, opts.Exclude)
	return t
}

// do prepares the target and scans it. The errors do not have paths of the server.
func (t *task) do(ctx context.Context, match matcher, logger *slog.Logger) (out findings, err error) {
	defer func() {
		if err != nil {
			err = hidePath(err, t.DataDir)
		}
	}()
	eo := engine.Options{TempDir: t.Work, Name: t.Name, Input: t.Input, Match: match}
	img, err := t.image(ctx)
	if err != nil {
		return out, err
	}
	var warnings []string
	if img != nil {
		out.Digest = img.Digest
		eo.Target, eo.Source, eo.Describe = t.tree(), dir.Name, func(scan *model.Scan) {
			img.Describe(scan)
			if t.SHA256 != "" {
				scan.Metadata.Target.Hashes = map[string]string{"SHA-256": t.SHA256}
			}
		}
	} else if eo.Target, eo.Source, warnings, err = t.prepare(ctx, &out); err != nil {
		return out, err
	}
	reg, err := registry(&t.Engine, t.Disabled, logger)
	if err != nil {
		return out, err
	}
	defer reg.Close()
	if out.Scan, err = app.NewEngine(reg, &t.Engine, logger).Run(ctx, eo); err != nil {
		return out, err
	}
	for _, w := range warnings {
		out.Scan.Warn("", "", w)
	}
	return out, nil
}

func (t *task) tree() string { return filepath.Join(t.Work, "tree") }

// hidePath removes the paths of the server from an error shown to the users.
func hidePath(err error, dir string) error {
	if strings.Contains(err.Error(), dir) {
		return errors.New(strings.ReplaceAll(err.Error(), dir, "…"))
	}
	return err
}

var errNoUpload = errors.New("the upload is no longer there")

// image writes the files of an image in the directory of the tree; nil if the target is not one.
func (t *task) image(ctx context.Context) (img *image.Image, err error) {
	limit := int64(t.Engine.Scan.MaxTotalBytes)
	switch t.Kind {
	case store.KindImage:
		if img, err = image.NewFetcher(t.Registries).Fetch(ctx, t.ImageRef, t.Platform, (*image.Credential)(t.Credential), filepath.Join(t.Work, "image")); err != nil {
			return nil, err
		}
	case store.KindFile:
		var ok bool
		if img, ok, err = image.Open(ctx, t.Upload, t.Platform, t.Work, limit); errors.Is(err, os.ErrNotExist) {
			return nil, errNoUpload
		} else if err != nil || !ok {
			return nil, err
		}
	default:
		return nil, nil
	}
	defer img.Close()
	return img, img.Extract(ctx, t.tree(), limit)
}

// prepare puts the target in the working directory and returns what to scan.
func (t *task) prepare(ctx context.Context, out *findings) (target, source string, warnings []string, err error) {
	switch t.Kind {
	case store.KindGit:
		res, err := gitfetch.New(t.Git).Fetch(ctx, t.GitURL, t.GitRef, t.Credential, filepath.Join(t.Work, "git"), t.tree())
		if err != nil {
			return "", "", nil, err
		}
		out.Commit = res.Commit
		return t.tree(), dir.Name, res.Warnings, nil

	case store.KindDirectory:
		if t.InPlace {
			return t.Upload, dir.Name, nil, nil
		}
		f, err := os.Open(t.Upload)
		if err != nil {
			return "", "", nil, errNoUpload
		}
		defer f.Close()
		d, err := unpack.Open(t.tree(), int64(t.Engine.Scan.MaxTotalBytes), unpack.MaxFiles)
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
		return t.tree(), dir.Name, warnings, nil
	}
	// The plugins look at the name of the file: a link gives back the original one.
	if _, err := os.Stat(t.Upload); err != nil {
		return "", "", nil, errNoUpload
	}
	d := filepath.Join(t.Work, "file")
	if err := os.Mkdir(d, 0o700); err != nil {
		return "", "", nil, err
	}
	target = filepath.Join(d, t.Name)
	return target, file.Name, nil, os.Symlink(t.Upload, target)
}

// registry activates the plugins of the server without those disabled by the project.
func registry(cfg *config.Config, disabled []string, logger *slog.Logger) (*plugin.Registry, error) {
	reg := app.NewPlugins()
	known := reg.Registered()
	for n, c := range cfg.Plugins {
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
	if err := app.Activate(reg, cfg, sel, logger); err != nil {
		return nil, errors.Join(err, reg.Close())
	}
	return reg, nil
}
