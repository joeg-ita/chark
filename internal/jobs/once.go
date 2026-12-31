package jobs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Local is a scan asked for on the machine of the service, by who runs it.
type Local struct {
	Target   string // path, https URL of a git repository or docker://IMAGE
	Name     string // default: from the target
	Ref      string // of the repository
	Platform string // of the image
	Exclude  []string
	Match    func(context.Context, *model.Scan) error // nil: the vulnerabilities are not looked for
}

// Once does a scan without the queue and the database, and returns its result: the service can
// have no store. The directories are read where they are.
func (s *Service) Once(ctx context.Context, l Local) ([]byte, error) {
	sc := store.Scan{Name: l.Name}
	if ref, ok := strings.CutPrefix(l.Target, "docker://"); ok {
		sc.Kind, sc.ImageRef, sc.Name = store.KindImage, ref, cmp.Or(l.Name, ref)
	} else if strings.Contains(l.Target, "://") {
		sc.Kind, sc.GitURL, sc.GitRef, sc.Name = store.KindGit, l.Target, l.Ref, cmp.Or(l.Name, strings.TrimSuffix(filepath.Base(l.Target), ".git"))
	} else {
		st, err := os.Stat(l.Target)
		if err != nil {
			return nil, err
		}
		if sc.Upload, err = filepath.Abs(l.Target); err != nil {
			return nil, err
		}
		sc.Kind, sc.Name = store.KindFile, cmp.Or(l.Name, filepath.Base(sc.Upload))
		if st.IsDir() {
			sc.Kind = store.KindDirectory
		} else if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is neither a file nor a directory", l.Target)
		}
	}
	if l.Ref != "" && sc.Kind != store.KindGit {
		return nil, errors.New("a ref is only for git repositories")
	}
	work, err := os.MkdirTemp(s.work(), "once-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	path := sc.Upload
	sc.Upload = ""
	t := s.task(sc, api.ProjectSettings{}, api.ScanOptions{Platform: l.Platform, Exclude: l.Exclude}, work)
	t.Upload, t.InPlace = path, true
	ctx, cancel := context.WithTimeoutCause(ctx, s.Timeout, errTimeout)
	defer cancel()
	var f findings
	if len(s.Isolate) > 0 {
		f, err = t.isolated(ctx, s.Isolate, l.Match, s.logger)
	} else {
		f, err = t.do(ctx, l.Match, s.logger)
	}
	if err != nil {
		if cause := context.Cause(ctx); errors.Is(cause, errTimeout) {
			return nil, cause
		}
		return nil, err
	}
	return encode(f.Scan)
}
