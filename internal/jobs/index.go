package jobs

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/model"
)

// IndexFormat changes when what is taken from the results does: they are all read again.
const IndexFormat = 1

// index makes the last result of each target searchable. It covers also the results made before
// there was an index, and those that become the last one because a scan was deleted.
func (s *Service) index(ctx context.Context) error {
	for ctx.Err() == nil {
		err := s.store.Tx(ctx, func(tx store.Store) error {
			sc, err := tx.ClaimIndex(ctx, IndexFormat)
			if err != nil {
				return err
			}
			b, err := tx.ScanResult(ctx, sc.ID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			x := store.ScanIndex{Format: IndexFormat}
			if scan, err := decode(b); err != nil {
				s.logger.Error("reading a result for the search", "scan", sc.ID, "error", err)
			} else {
				x = indexOf(scan)
			}
			return tx.SetIndex(ctx, sc, x)
		})
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// clean makes a text of a result safe for a key of the database: these come from the artifacts,
// and can be of any length.
func clean(s string, size int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ToValidUTF8(s[:min(len(s), size)], "")
}

func indexOf(scan *model.Scan) store.ScanIndex {
	db := scan.Metadata.VulnDB
	out := store.ScanIndex{Format: IndexFormat, Readable: true, Unchecked: db == nil || len(db.Unchecked) > 0}
	// Several copies of a component, or places of a vulnerability, are one row.
	type key [4]string
	components := map[key]int{}
	entry := func(c *model.Component) store.IndexedComponent {
		name := c.Name
		if c.Group != "" {
			name = c.Group + ":" + name
		}
		return store.IndexedComponent{Ecosystem: clean(c.Ecosystem, 100), Name: clean(name, 500), Version: clean(c.Version, 200), Short: clean(c.Name, 500),
			PURL: clean(c.PURL, 2000), Development: c.Scope == model.ScopeExcluded}
	}
	for _, c := range scan.Components {
		if c.ID == scan.Metadata.Target.Root || c.Name == "" {
			continue
		}
		e := entry(c)
		k := key{e.Ecosystem, e.Name, e.Version}
		if i, ok := components[k]; ok {
			old := &out.Components[i]
			old.Development, old.PURL = old.Development && e.Development, cmp.Or(old.PURL, e.PURL)
			continue
		}
		components[k] = len(out.Components)
		out.Components = append(out.Components, e)
	}
	vulns := map[key]int{}
	for _, v := range scan.Vulnerabilities {
		names := []string{}
		for _, n := range append([]string{v.ID}, v.Aliases...) {
			names = append(names, strings.ToLower(clean(n, 100)))
		}
		for _, a := range v.Affects {
			c := scan.Component(a.Component)
			if c == nil {
				continue
			}
			e, status, fixed := entry(c), "", []string{}
			if a.Assessment != nil {
				status = a.Assessment.Status
			}
			for _, f := range a.Fixed {
				fixed = append(fixed, clean(f, 200))
			}
			row := store.IndexedVulnerability{ID: clean(v.ID, 100), Ecosystem: e.Ecosystem, Component: e.Name, Version: e.Version, Names: slices.Compact(names),
				Severity: v.Severity, Exploited: v.Exploited != nil, Fixed: fixed, Development: e.Development, Status: status}
			k := key{row.ID, row.Ecosystem, row.Component, row.Version}
			i, ok := vulns[k]
			if !ok {
				vulns[k] = len(out.Vulnerabilities)
				out.Vulnerabilities = append(out.Vulnerabilities, row)
				continue
			}
			// A copy that is affected counts more than one that is not.
			old := &out.Vulnerabilities[i]
			old.Development = old.Development && e.Development
			if dismissed(old.Status) && !dismissed(status) {
				old.Status = status
			}
		}
	}
	return out
}

func dismissed(status string) bool {
	return status == model.StatusNotAffected || status == model.StatusFixed
}
