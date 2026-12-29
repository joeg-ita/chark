package vulndb

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A snapshot has the data of a server for one that is not on the Internet: JSON Lines,
// compressed. The first line is the header; each feed is a line followed by its records.

const snapshotFormat = "chark-vulndb/1"

// maxLine limits a line of a snapshot.
const maxLine = 64 << 20

type snapshotHeader struct {
	Format  string    `json:"format"`
	Created time.Time `json:"created"`
	Feeds   int       `json:"feeds"`
}

type snapshotFeed struct {
	Name      string    `json:"feed"`
	UpdatedAt time.Time `json:"updatedAt"`
	CheckedAt time.Time `json:"checkedAt"`
	Records   int64     `json:"records"`
}

// Reader reads all the data, as it is at one moment.
type Reader interface {
	VulnFeeds(ctx context.Context) ([]Feed, error)
	AllRecords(ctx context.Context, feed string) iter.Seq2[Record, error]
	// AllScores returns those of EPSS.
	AllScores(ctx context.Context) iter.Seq2[Exploit, error]
}

var nvdFeed = regexp.MustCompile(`^nvd-[0-9]{4}$`)

func known(feed string) bool {
	return Ecosystems[feed] != "" || feed == FriendsOfPHP || feed == RubySec || feed == KEV || feed == EPSS || feed == EUVD || nvdFeed.MatchString(feed)
}

// Export writes a snapshot and returns its feeds and its SHA-512, to be signed.
func Export(ctx context.Context, r Reader, w io.Writer, now time.Time) ([]Feed, []byte, error) {
	feeds, err := r.VulnFeeds(ctx)
	if err != nil {
		return nil, nil, err
	}
	if len(feeds) == 0 {
		return nil, nil, errors.New("there is no vulnerability data to export")
	}
	h := sha512.New()
	gz := gzip.NewWriter(io.MultiWriter(w, h))
	enc := json.NewEncoder(gz)
	if err := enc.Encode(snapshotHeader{snapshotFormat, now.UTC().Truncate(time.Second), len(feeds)}); err != nil {
		return nil, nil, err
	}
	for _, f := range feeds {
		if err := enc.Encode(snapshotFeed{f.Name, f.UpdatedAt.UTC(), f.CheckedAt.UTC(), f.Records}); err != nil {
			return nil, nil, err
		}
		n := int64(0)
		if f.Name != EPSS {
			err = copyRows(enc, r.AllRecords(ctx, f.Name), &n)
		} else {
			err = copyRows(enc, r.AllScores(ctx), &n)
		}
		if err == nil && n != f.Records {
			err = fmt.Errorf("feed %s: %d records instead of %d", f.Name, n, f.Records)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	if err := gz.Close(); err != nil { // it writes the end of the file: the digest comes after
		return nil, nil, err
	}
	return feeds, h.Sum(nil), nil
}

func copyRows[T any](enc *json.Encoder, rows iter.Seq2[T, error], n *int64) error {
	for v, err := range rows {
		if err != nil {
			return err
		}
		if err := enc.Encode(v); err != nil {
			return err
		}
		*n++
	}
	return nil
}

// Digest is the SHA-512 of a snapshot.
func Digest(r io.Reader) ([]byte, error) {
	h := sha512.New()
	_, err := io.Copy(h, r)
	return h.Sum(nil), err
}

// Import loads a snapshot whose signature was verified. A feed older than the one that is
// there is skipped, unless force: a snapshot must not hide what is already known.
func Import(ctx context.Context, db DB, r io.Reader, force bool) (loaded, skipped []Feed, err error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, fmt.Errorf("not a snapshot: %w", err)
	}
	lines := bufio.NewScanner(gz)
	lines.Buffer(make([]byte, 64<<10), maxLine)
	next := func(v any) error {
		if !lines.Scan() {
			if err := lines.Err(); err != nil {
				return err
			}
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(lines.Bytes(), v)
	}
	var h snapshotHeader
	if err := next(&h); err != nil {
		return nil, nil, fmt.Errorf("not a snapshot: %w", err)
	}
	if h.Format != snapshotFormat {
		return nil, nil, fmt.Errorf("snapshot in the format %q, not %q", h.Format, snapshotFormat)
	}
	there, err := db.VulnFeeds(ctx)
	if err != nil {
		return nil, nil, err
	}
	for range h.Feeds {
		var sf snapshotFeed
		if err := next(&sf); err != nil {
			return loaded, skipped, fmt.Errorf("reading the snapshot: %w", err)
		}
		if !known(sf.Name) {
			return loaded, skipped, fmt.Errorf("the snapshot has the unknown feed %q: this server may be too old for it", sf.Name)
		}
		// Without ETag: the next download, if there is one, does not trust it.
		f := &Feed{Name: sf.Name, UpdatedAt: sf.UpdatedAt, CheckedAt: sf.CheckedAt, Records: sf.Records}
		i := slices.IndexFunc(there, func(k Feed) bool { return k.Name == f.Name })
		skip := i >= 0 && there[i].UpdatedAt.After(f.UpdatedAt) && !force
		if f.Name != EPSS {
			err = importRows(next, sf.Records, skip, func(rows iter.Seq2[Record, error]) error {
				return db.ReplaceRecords(ctx, f, checked(rows, func(r Record) bool { return r.valid(f.Name) }))
			})
		} else {
			err = importRows(next, sf.Records, skip, func(rows iter.Seq2[Exploit, error]) error {
				return db.ReplaceScores(ctx, f, checked(rows, func(e Exploit) bool { return e.CVE != "" && e.Score != nil }))
			})
		}
		if err != nil {
			return loaded, skipped, fmt.Errorf("feed %s: %w", f.Name, err)
		}
		if skip {
			skipped = append(skipped, *f)
		} else {
			loaded = append(loaded, *f)
		}
	}
	return loaded, skipped, nil
}

// valid reports whether a record is what its feed has.
func (r Record) valid(feed string) bool {
	if r.Key == "" {
		return false
	}
	if strings.HasPrefix(feed, NVD+"-") && r.Key == coverageKey {
		var c coverage
		return json.Unmarshal(r.Data, &c) == nil && c.Feed == feed
	}
	if Ecosystems[feed] == "" && feed != FriendsOfPHP && feed != RubySec && !(strings.HasPrefix(feed, NVD+"-") && strings.HasPrefix(r.Key, productKey)) {
		return (&Exploit{}).Add(feed, r.Data) == nil
	}
	var a Advisory
	release := distros[feed] != nil && strings.HasSuffix(r.Key, "/") // see releaseKey
	return json.Unmarshal(r.Data, &a) == nil && (a.ID != "") != release
}

// checked refuses the rows that are not valid.
func checked[T any](rows iter.Seq2[T, error], valid func(T) bool) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		for v, err := range rows {
			if err == nil && !valid(v) {
				err = errors.New("a record is not valid")
			}
			if !yield(v, err) || err != nil {
				return
			}
		}
	}
}

func importRows[T any](next func(any) error, n int64, skip bool, load func(iter.Seq2[T, error]) error) error {
	rows := func(yield func(T, error) bool) {
		for range n {
			var v T
			err := next(&v)
			if !yield(v, err) || err != nil {
				return
			}
		}
	}
	if !skip {
		return load(rows)
	}
	for _, err := range rows {
		if err != nil {
			return err
		}
	}
	return nil
}
