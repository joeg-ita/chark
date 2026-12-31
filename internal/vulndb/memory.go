package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/joeg-ita/chark/pkg/model"
)

// Once downloads the public data about the ecosystems of a scan, compares the scan with it and
// forgets it. The sources are asked for whole ecosystems: they do not learn the packages. The
// NVD is left out, because it is large and mostly completes the others: the packages of C and
// C++, that only it knows, are reported as not checked.
func (u Updater) Once(ctx context.Context, s *model.Scan) error {
	m := &memory{feeds: map[string]Feed{}, records: map[string]map[string][]Record{}, wanted: map[string]map[string]bool{}}
	u.Sources.Ecosystems = nil
	byEcosystem, _, _ := packages(s)
	for _, eco := range slices.Sorted(maps.Keys(byEcosystem)) {
		if Ecosystems[eco] == "" {
			continue
		}
		u.Sources.Ecosystems = append(u.Sources.Ecosystems, eco)
		names := map[string]bool{}
		for _, p := range byEcosystem[eco] {
			names[p.name] = true
		}
		m.wanted[eco] = names
		if c := community[eco]; c != "" {
			m.wanted[c] = names
		}
	}
	u.DB, u.Sources.NVD, u.Sources.EUVD = m, "", ""
	if len(u.Sources.Ecosystems) > 0 {
		// What is missing is declared by the matcher.
		if err := u.Update(ctx, 0); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			u.Logger.Error("downloading the vulnerability data", "error", err)
		}
	}
	return (&Matcher{DB: m, Now: u.Now}).Match(ctx, s)
}

// memory is a DB that keeps only what one scan needs.
type memory struct {
	feeds   map[string]Feed
	records map[string]map[string][]Record // by feed and key
	scores  map[string]Exploit
	wanted  map[string]map[string]bool // the packages, by feed; a feed that is not here is kept whole
}

// VulnFeeds implements Data.
func (m *memory) VulnFeeds(context.Context) ([]Feed, error) {
	return slices.SortedFunc(maps.Values(m.feeds), func(a, b Feed) int { return strings.Compare(a.Name, b.Name) }), nil
}

// Advisories implements Data.
func (m *memory) Advisories(_ context.Context, feed string, names []string) (out []Record, err error) {
	for _, n := range names {
		out = append(out, m.records[feed][n]...)
	}
	return out, nil
}

// Exploits implements Data.
func (m *memory) Exploits(_ context.Context, cves []string) (out []Exploit, err error) {
	for _, cve := range slices.Compact(slices.Sorted(slices.Values(cves))) {
		e, found := m.scores[cve]
		e.CVE = cve
		for _, r := range m.records[KEV][cve] {
			found = true
			if err := e.Add(KEV, r.Data); err != nil {
				return nil, err
			}
		}
		if found {
			out = append(out, e)
		}
	}
	return out, nil
}

// AsOf implements DB. There is no history: Once does not ask for it.
func (m *memory) AsOf(time.Time) Data { return m }

// TouchFeed implements DB.
func (m *memory) TouchFeed(_ context.Context, name string, at time.Time) error {
	f := m.feeds[name]
	f.Name, f.CheckedAt = name, at
	m.feeds[name] = f
	return nil
}

// ReplaceRecords implements DB.
func (m *memory) ReplaceRecords(_ context.Context, f *Feed, records iter.Seq2[Record, error]) error {
	kept, names := map[string][]Record{}, m.wanted[f.Name]
	f.Records = 0
	for r, err := range records {
		if err != nil {
			return err
		}
		f.Records++
		// A key that ends with / says that a release of a distribution is covered.
		if names == nil || names[r.Key] || strings.HasSuffix(r.Key, "/") {
			r.Data = json.RawMessage(slices.Clone(r.Data))
			kept[r.Key] = append(kept[r.Key], r)
		}
	}
	m.records[f.Name], m.feeds[f.Name] = kept, *f
	return nil
}

// ReplaceScores implements DB.
func (m *memory) ReplaceScores(_ context.Context, f *Feed, scores iter.Seq2[Exploit, error]) error {
	if f.Name != EPSS {
		return errors.ErrUnsupported
	}
	all := map[string]Exploit{}
	for e, err := range scores {
		if err != nil {
			return err
		}
		all[e.CVE] = e
	}
	f.Records = int64(len(all))
	m.scores, m.feeds[f.Name] = all, *f
	return nil
}
