package vulndb

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Limits on what a source can send.
const (
	maxDownload = 4 << 30
	maxRecord   = 32 << 20
	maxTime     = 30 * time.Minute // for each attempt
)

// Sources of the data. A URL that is empty turns its feed off.
type Sources struct {
	OSV, KEV, EPSS string // OSV is the parent of <ecosystem>/all.zip
	NVD, EUVD      string // NVD is the parent of nvdcve-2.0-<year>.json.gz
	// Archives of their repositories, asked for with their ecosystem.
	FriendsOfPHP, RubySec string
	Ecosystems            []string
}

// firstNVD is the first yearly feed of the NVD: it has the previous years too.
const firstNVD = 2002

var errNotFound = errors.New("not found")

// Updater downloads the feeds.
type Updater struct {
	DB      DB
	Sources Sources
	Dir     string // for the downloads
	Logger  *slog.Logger
	Client  *http.Client
	// Pause is the wait before the first retry.
	Pause time.Duration
	Now   func() time.Time
}

// NewClient returns the client for the feeds. It honors the proxy of the environment.
func NewClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = time.Minute
	return &http.Client{Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if via[0].URL.Scheme == "https" && r.URL.Scheme != "https" {
			return errors.New("redirected from https to " + r.URL.Scheme)
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
}

// Run updates the feeds when their last check is older than the interval, until the context
// ends. The time of the check is in the database: many servers share the work, and one that
// restarts does not download again.
func (u *Updater) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(min(every, time.Hour)) // a feed that failed is asked again in an hour
	defer t.Stop()
	for {
		if err := u.Update(ctx, every); err != nil && ctx.Err() == nil {
			u.Logger.Error("updating the vulnerability database", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Update refreshes the feeds not checked for a while. A feed that fails keeps its data and
// does not stop the others.
func (u *Updater) Update(ctx context.Context, olderThan time.Duration) error {
	feeds, err := u.DB.VulnFeeds(ctx)
	if err != nil {
		return err
	}
	known := map[string]Feed{}
	for _, f := range feeds {
		known[f.Name] = f
	}
	covered, err := coverages(ctx, u.DB)
	if err != nil {
		return err
	}
	type job struct {
		name, url string
		load      func(context.Context, *Feed, *os.File) error
	}
	var todo []job
	if u.Sources.KEV != "" {
		todo = append(todo, job{KEV, u.Sources.KEV, u.loadKEV})
	}
	if u.Sources.EPSS != "" {
		todo = append(todo, job{EPSS, u.Sources.EPSS, u.loadEPSS})
	}
	if u.Sources.EUVD != "" {
		todo = append(todo, job{EUVD, u.Sources.EUVD, u.loadEUVD})
	}
	if u.Sources.NVD != "" {
		for y := firstNVD; y <= u.Now().UTC().Year(); y++ {
			todo = append(todo, job{fmt.Sprint(NVD, "-", y), fmt.Sprintf("%s/nvdcve-2.0-%d.json.gz", strings.TrimRight(u.Sources.NVD, "/"), y), u.loadNVD})
		}
	}
	if u.Sources.OSV != "" {
		for _, eco := range u.Sources.Ecosystems {
			todo = append(todo, job{eco, strings.TrimRight(u.Sources.OSV, "/") + "/" + url.PathEscape(Ecosystems[eco]) + "/all.zip", u.loadOSV})
		}
	}
	for _, c := range []struct{ eco, url string }{{"composer", u.Sources.FriendsOfPHP}, {"gem", u.Sources.RubySec}} {
		if c.url != "" && slices.Contains(u.Sources.Ecosystems, c.eco) {
			todo = append(todo, job{community[c.eco], c.url, u.loadCommunity})
		}
	}
	if err := os.MkdirAll(u.Dir, 0o700); err != nil {
		return err
	}
	u.clean()
	var errs []error
	for _, j := range todo {
		start := time.Now()
		f, ok := known[j.name]
		// What was taken from the NVD depends on the list of the products: with another one the
		// same file must be read again.
		outdated := strings.HasPrefix(j.name, NVD+"-") && !maps.Equal(covered[j.name], products().entries)
		if ok && !outdated && u.Now().Sub(f.CheckedAt) < olderThan {
			continue
		}
		f.Name = j.name
		if outdated {
			f.ETag = ""
		}
		changed, err := u.refresh(ctx, &f, j.url, j.load)
		switch {
		case errors.Is(err, errNotFound) && j.name == fmt.Sprint(NVD, "-", u.Now().UTC().Year()):
			u.Logger.Info("the NVD has not published this year yet", "feed", j.name)
		case err != nil:
			errs = append(errs, fmt.Errorf("feed %s: %w", j.name, err))
		case changed:
			u.Logger.Info("vulnerability feed updated", "feed", j.name, "records", f.Records, "date", f.UpdatedAt.UTC().Format(time.RFC3339), "duration", time.Since(start).Round(time.Millisecond))
		default:
			u.Logger.Info("vulnerability feed already up to date", "feed", j.name)
		}
	}
	return errors.Join(errs...)
}

// clean removes the downloads left by a server that died.
func (u *Updater) clean() {
	left, _ := filepath.Glob(filepath.Join(u.Dir, "feed-*")) // the pattern is valid
	for _, p := range left {
		if st, err := os.Stat(p); err == nil && time.Since(st.ModTime()) > 24*time.Hour {
			_ = os.Remove(p) // another server may have done it
		}
	}
}

func (u *Updater) refresh(ctx context.Context, f *Feed, rawURL string, load func(context.Context, *Feed, *os.File) error) (changed bool, err error) {
	// Any failure removes the file, which nothing else uses.
	tmp, err := os.CreateTemp(u.Dir, "feed-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	pause := u.Pause
	for attempt := 1; ; attempt++ {
		changed, err = u.download(ctx, f, rawURL, tmp)
		if err == nil || attempt == 3 || errors.Is(err, plugin.ErrPermanent) {
			break
		}
		u.Logger.Warn("downloading a vulnerability feed, trying again", "feed", f.Name, "error", err)
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(pause):
			pause *= 4
		}
	}
	if err != nil {
		return false, err
	}
	f.CheckedAt = u.Now()
	if !changed {
		return false, u.DB.TouchFeed(ctx, f.Name, f.CheckedAt)
	}
	return true, load(ctx, f, tmp)
}

// download writes the feed to a file, unless it is still the one of f.ETag.
func (u *Updater) download(ctx context.Context, f *Feed, rawURL string, tmp *os.File) (bool, error) {
	if err := errors.Join(tmp.Truncate(0), rewind(tmp)); err != nil {
		return false, plugin.Permanent(err)
	}
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, plugin.Permanent(err)
	}
	req.Header.Set("User-Agent", "chark/"+version.Version)
	if f.ETag != "" {
		req.Header.Set("If-None-Match", f.ETag)
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return false, hideURL(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return false, nil
	case resp.StatusCode != http.StatusOK:
		err := fmt.Errorf("the source answered %s", resp.Status)
		if resp.StatusCode == http.StatusNotFound {
			err = fmt.Errorf("%w: %w", errNotFound, err)
		}
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			err = plugin.Permanent(err)
		}
		return false, err
	}
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return false, err
	}
	if n > maxDownload {
		return false, plugin.Permanent(errors.New("the feed is too large"))
	}
	f.ETag, f.UpdatedAt = resp.Header.Get("ETag"), u.Now()
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		f.UpdatedAt = t
	}
	return true, plugin.Permanent(rewind(tmp))
}

func rewind(f *os.File) error { _, err := f.Seek(0, io.SeekStart); return err }

// hideURL drops the URL of a mirror, which may hold a password.
func hideURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// loadOSV reads a zip with one JSON file for each record.
func (u *Updater) loadOSV(ctx context.Context, f *Feed, file *os.File) error {
	return u.loadZip(ctx, f, file, func(z *zip.File) bool { return path.Ext(z.Name) == ".json" }, func(_ string, b []byte) ([]Record, error) { return parseOSV(f.Name, b) })
}

// loadCommunity reads the archive of a repository, with one YAML file for each advisory.
func (u *Updater) loadCommunity(ctx context.Context, f *Feed, file *os.File) error {
	return u.loadZip(ctx, f, file, func(z *zip.File) bool { return isAdvisory(f.Name, z) }, communityParser(f.Name))
}

func (u *Updater) loadZip(ctx context.Context, f *Feed, file *os.File, want func(*zip.File) bool, parse func(string, []byte) ([]Record, error)) error {
	st, err := file.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(file, st.Size())
	if err != nil {
		return err
	}
	skipped := 0
	if err := u.DB.ReplaceRecords(ctx, f, readRecords(ctx, f.Name, slices.DeleteFunc(zr.File, func(z *zip.File) bool { return !want(z) }), parse, &skipped)); err != nil {
		return err
	}
	if skipped > 0 {
		u.Logger.Warn("vulnerability records that could not be read", "feed", f.Name, "count", skipped)
	}
	return nil
}

// readRecords parses the records in parallel. Few unreadable ones are skipped and counted, many
// are an error: the format changed.
func readRecords(ctx context.Context, ecosystem string, files []*zip.File, parse func(string, []byte) ([]Record, error), skipped *int) iter.Seq2[Record, error] {
	type result struct {
		records []Record
		err     error
	}
	return func(yield func(Record, error) bool) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		in, out := make(chan *zip.File), make(chan result, 64)
		go func() {
			defer close(in)
			for _, f := range files {
				select {
				case in <- f:
				case <-ctx.Done():
					return
				}
			}
		}()
		var wg sync.WaitGroup
		for range max(1, runtime.GOMAXPROCS(0)/2) { // the scans need the rest
			wg.Go(func() {
				for f := range in {
					var r result
					var b []byte
					if b, r.err = readZip(f); r.err == nil {
						r.records, r.err = parse(f.Name, b)
					}
					select {
					case out <- r:
					case <-ctx.Done():
						return
					}
				}
			})
		}
		go func() { wg.Wait(); close(out) }()
		n := 0
		releases := map[string]bool{}
		for r := range out {
			if r.err != nil {
				if *skipped++; *skipped > 10+len(files)/100 {
					yield(Record{}, fmt.Errorf("too many unreadable records, the last because of: %w", r.err))
					return
				}
				continue
			}
			for _, rec := range r.records {
				n++
				if release, _, ok := strings.Cut(rec.Key, "/"); ok && distros[ecosystem] != nil {
					releases[release] = true
				}
				if !yield(rec, nil) {
					return
				}
			}
		}
		for _, rec := range covered(releases) {
			if !yield(rec, nil) {
				return
			}
		}
		if err := ctx.Err(); err != nil {
			yield(Record{}, err)
		} else if n == 0 {
			yield(Record{}, errors.New("no records for this ecosystem"))
		}
	}
}

func readZip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxRecord+1))
	if err == nil && len(b) > maxRecord {
		err = errors.New("record too large")
	}
	return b, err
}

func (u *Updater) loadKEV(ctx context.Context, f *Feed, file *os.File) error {
	var doc struct {
		DateReleased    time.Time `json:"dateReleased"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Added      string `json:"dateAdded"`
			Due        string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(file).Decode(&doc); err != nil {
		return err
	}
	if !doc.DateReleased.IsZero() {
		f.UpdatedAt = doc.DateReleased
	}
	all := map[string]model.Exploited{}
	for _, v := range doc.Vulnerabilities {
		if v.CVE != "" {
			all[v.CVE] = model.Exploited{Added: v.Added, Due: v.Due, Ransomware: v.Ransomware == "Known"}
		}
	}
	if len(all) == 0 {
		return errors.New("the catalog is empty")
	}
	return u.DB.ReplaceRecords(ctx, f, func(yield func(Record, error) bool) {
		for _, k := range slices.Sorted(maps.Keys(all)) {
			b, err := json.Marshal(all[k])
			if !yield(Record{Key: k, Data: b}, err) || err != nil {
				return
			}
		}
	})
}

// loadEPSS reads a gzip CSV: a comment with the date, the header, then cve,epss,percentile.
func (u *Updater) loadEPSS(ctx context.Context, f *Feed, file *os.File) error {
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	r := csv.NewReader(io.LimitReader(gz, 1<<30))
	r.Comment, r.ReuseRecord, r.FieldsPerRecord = '#', true, 3
	head, err := r.Read()
	if err != nil {
		return err
	}
	if !slices.Equal(head, []string{"cve", "epss", "percentile"}) {
		return fmt.Errorf("unexpected header %q", head)
	}
	return u.DB.ReplaceScores(ctx, f, func(yield func(Exploit, error) bool) {
		for n := 0; ; n++ {
			row, err := r.Read()
			if err == io.EOF && n > 0 {
				return
			}
			e := Exploit{Score: &model.EPSS{}}
			if err == nil {
				e.CVE = row[0]
				var err1, err2 error
				e.Score.Score, err1 = strconv.ParseFloat(row[1], 64)
				e.Score.Percentile, err2 = strconv.ParseFloat(row[2], 64)
				err = errors.Join(err1, err2)
			}
			if !yield(e, err) || err != nil {
				return
			}
		}
	})
}
