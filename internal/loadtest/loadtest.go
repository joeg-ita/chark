// Package loadtest asks a server for many scans and measures how it does them.
package loadtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

// Options of a test. The projects are named PREFIX-N and created if missing.
type Options struct {
	Prefix   string
	Projects int
	Targets  int // of each project
	Scans    int
	Waiting  int // scans asked for at once
	Files    []string
	Poll     time.Duration
}

// Result is a scan that ended.
type Result struct {
	File, Error string
	Wait, Run   time.Duration
}

// Report is what was measured.
type Report struct {
	Results []Result
	Refused int // times that the queue was full
	Elapsed time.Duration
}

// Run does the scans. The errors of the single scans are in the report.
func Run(ctx context.Context, cl *client.Client, o Options) (*Report, error) {
	if o.Projects < 1 || o.Targets < 1 || o.Scans < 1 || o.Waiting < 1 || len(o.Files) == 0 {
		return nil, errors.New("projects, targets, scans, waiting and files must be at least one")
	}
	for i := range o.Projects {
		err := cl.Do(ctx, "POST", client.Path("projects"), api.CreateProjectRequest{Slug: project(o, i), Name: project(o, i)}, nil)
		if err != nil && !client.HasCode(err, api.CodeConflict) {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	r := &Report{}
	var mu sync.Mutex
	next := make(chan int)
	var wg sync.WaitGroup
	start := time.Now()
	for range o.Waiting {
		wg.Go(func() {
			for i := range next {
				res, refused, err := one(ctx, cl, o, i)
				if err != nil {
					cancel(err)
					continue
				}
				mu.Lock()
				r.Results, r.Refused = append(r.Results, res), r.Refused+refused
				mu.Unlock()
			}
		})
	}
	for i := range o.Scans {
		next <- i // after an error the others end at once
	}
	close(next)
	wg.Wait()
	r.Elapsed = time.Since(start)
	return r, context.Cause(ctx)
}

func project(o Options, i int) string { return fmt.Sprintf("%s-%d", o.Prefix, i%o.Projects) }

func one(ctx context.Context, cl *client.Client, o Options, i int) (r Result, refused int, err error) {
	file := o.Files[i%len(o.Files)]
	r.File = filepath.Base(file)
	in := api.UploadScanRequest{Name: r.File, Kind: "file", Target: fmt.Sprintf("t%d", i/o.Projects%o.Targets)}
	var sc api.Scan
	for {
		sc, err = cl.Upload(ctx, project(o, i), in, func(w io.Writer) error {
			f, err := os.Open(file)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(w, f)
			return err
		})
		if !client.HasCode(err, api.CodeQueueFull) && !client.HasCode(err, api.CodeStorageFull) {
			break
		}
		refused++
		if err := sleep(ctx, o.Poll); err != nil {
			return r, refused, err
		}
	}
	for err == nil && sc.FinishedAt == nil {
		if err = sleep(ctx, o.Poll); err == nil {
			err = cl.Do(ctx, "GET", client.Path("projects", project(o, i), "scans", sc.ID), nil, &sc)
		}
	}
	if err != nil {
		return r, refused, err
	}
	if sc.StartedAt != nil {
		r.Wait, r.Run = sc.StartedAt.Sub(sc.CreatedAt), sc.FinishedAt.Sub(*sc.StartedAt)
	}
	if sc.Status != "succeeded" {
		r.Error = sc.Status + ": " + sc.Error
	}
	return r, refused, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-time.After(d):
		return nil
	}
}

// Write writes the report as a table.
func (r *Report) Write(w io.Writer) error {
	by := map[string][]Result{}
	var files []string
	failed := map[string]int{}
	for _, x := range r.Results {
		if by[x.File] == nil {
			files = append(files, x.File)
		}
		by[x.File] = append(by[x.File], x)
		if x.Error != "" {
			failed[x.Error]++
		}
	}
	slices.Sort(files)
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "FILE\tSCANS\tSCAN p50\tSCAN p95\tWAIT p50\tWAIT p95")
	for _, f := range files {
		run := func(x Result) time.Duration { return x.Run }
		wait := func(x Result) time.Duration { return x.Wait }
		fmt.Fprintf(t, "%s\t%d\t%s\t%s\t%s\t%s\n", f, len(by[f]), at(by[f], 50, run), at(by[f], 95, run), at(by[f], 50, wait), at(by[f], 95, wait))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	for _, e := range slices.Sorted(maps.Keys(failed)) {
		fmt.Fprintf(w, "%d not succeeded: %s\n", failed[e], e)
	}
	_, err := fmt.Fprintf(w, "%d scans in %s: %.0f per hour. The queue was full %d times.\n", len(r.Results), r.Elapsed.Round(time.Second),
		float64(len(r.Results))/r.Elapsed.Hours(), r.Refused)
	return err
}

// at returns a percentile.
func at(rs []Result, percent int, of func(Result) time.Duration) time.Duration {
	var ds []time.Duration
	for _, r := range rs {
		ds = append(ds, of(r))
	}
	slices.Sort(ds)
	return ds[min(len(ds)*percent/100, len(ds)-1)].Round(10 * time.Millisecond)
}
