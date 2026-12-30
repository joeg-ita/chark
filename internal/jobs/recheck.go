package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/diff"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/vex"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/pkg/model"
)

// recheck compares the last scan of each target with the vulnerability data loaded after it. The
// components are those found then. A result never changes: another outcome is a new scan.
func (s *Service) recheck(ctx context.Context) error {
	version, age, err := s.store.VulnVersion(ctx)
	if err != nil || version == 0 || age < s.Settle {
		return err
	}
	for ctx.Err() == nil {
		if err := s.recheckOne(ctx, version); errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// recheckOne works in a transaction that locks the scan: another server takes another one, and
// if this one dies nothing is lost.
func (s *Service) recheckOne(ctx context.Context, version int64) error {
	var log func()
	err := s.store.Tx(ctx, func(tx store.Store) error {
		sc, err := tx.ClaimRecheck(ctx, version)
		if err != nil {
			return err
		}
		l := s.logger.With("scan", sc.ID, "project", sc.ProjectID)
		result, err := tx.ScanResult(ctx, sc.ID)
		if err != nil {
			return fmt.Errorf("the result of scan %s: %v", sc.ID, err) // not ErrNotFound, which ends the work
		}
		docs, err := statements(ctx, tx, sc.ProjectID)
		if err != nil {
			return err
		}
		var data vulndb.Data = s.Vulns
		if d, ok := tx.(vulndb.Data); ok {
			data = d // another connection for each recheck could be one too many
		}
		out, before, after, err := s.rematch(ctx, data, result, docs)
		if errors.Is(err, errUnreadable) { // it will be the same until the data changes
			cause := err
			log = func() { s.Metrics.Rechecked("failed"); l.Error("checking a result again", "error", cause) }
			_, err := tx.FinishRecheck(ctx, sc.ID, version, s.now(), nil, "")
			return err
		}
		if err != nil {
			return err
		}
		created, err := tx.FinishRecheck(ctx, sc.ID, version, s.now(), out, system)
		if err != nil {
			return err
		}
		if out == nil {
			log = func() { s.Metrics.Rechecked("unchanged") }
			return nil
		}
		if s.NotifyBy.Enabled {
			hooks, err := tx.ListWebhooks(ctx, sc.ProjectID)
			if err != nil {
				return err
			}
			ds, err := s.messages(ctx, tx, hooks, created, sc.ID, before, after)
			if err != nil {
				return err
			}
			for _, d := range ds {
				if err := tx.AddDelivery(ctx, d); err != nil {
					return err
				}
			}
		}
		changes := diff.Compare(before, after).Vulnerabilities
		log = func() {
			signal(s.stale)
			s.Metrics.Rechecked("changed")
			l.Info("the vulnerability data changes the outcome of a scan", "recheck", created.ID, "changes", len(changes))
		}
		details := map[string]string{"of": sc.ID, "target": sc.Target}
		for _, c := range changes {
			n, _ := strconv.Atoi(details[c.Change])
			details[c.Change] = strconv.Itoa(n + 1)
		}
		return tx.AppendAudit(ctx, store.AuditEvent{At: s.now(), ActorKind: "system", ActorName: system, Action: "scan.recheck",
			ObjectType: "scan", ObjectID: created.ID, ProjectID: sc.ProjectID, Outcome: store.OutcomeSuccess, Details: details})
	})
	if err == nil {
		log()
	}
	return err
}

// system is the name of the server in what it does by itself.
const system = "chark-server"

// errUnreadable: a result cannot be checked, and trying again would not help.
var errUnreadable = errors.New("the result cannot be read")

// rematch looks for the vulnerabilities in a result again, and returns it as it was and as it is.
// The outcome is nil if it is the same.
func (s *Service) rematch(ctx context.Context, data vulndb.Data, result []byte, docs []vex.Named) (out *store.ScanOutcome, old, scan *model.Scan, err error) {
	defer func() {
		if p := recover(); p != nil {
			s.logger.Error("panic while checking a result again", "error", p, "stack", string(debug.Stack()))
			err = fmt.Errorf("%w: internal error", errUnreadable)
		}
	}()
	var scans [2]*model.Scan
	for i := range scans {
		if scans[i], err = decode(result); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %w", errUnreadable, err)
		}
	}
	old, scan = scans[0], scans[1]
	at := s.now().UTC().Truncate(time.Second)
	scan.Metadata.RecheckedAt = &at
	if err := lookAgain(ctx, &vulndb.Matcher{DB: data, Now: s.now}, old, scan, docs); err != nil {
		return nil, nil, nil, err
	}
	if len(diff.Compare(old, scan).Vulnerabilities) == 0 && !differ(old, scan) {
		return nil, old, scan, nil
	}
	out = &store.ScanOutcome{Status: store.Succeeded}
	if out.Vulnerabilities, err = json.Marshal(summary(scan)); err != nil {
		return nil, nil, nil, err
	}
	out.Result, err = encode(scan)
	return out, old, scan, err
}

// lookAgain replaces the vulnerabilities of a scan. What was found about the vulnerable code is
// kept from the old result.
func lookAgain(ctx context.Context, m *vulndb.Matcher, old, scan *model.Scan, docs []vex.Named) error {
	scan.Vulnerabilities = nil
	scan.Metadata.Warnings = slices.DeleteFunc(scan.Metadata.Warnings, func(w model.Warning) bool {
		return w.Plugin == "vulndb" || w.Plugin == recheckWarning || strings.HasPrefix(w.Plugin, vex.SourcePrefix)
	})
	if err := m.Match(ctx, scan); err != nil {
		return err
	}
	keepFindings(old, scan)
	vex.Apply(scan, docs)
	scan.Normalize()
	return nil
}

const recheckWarning = "recheck"

// place is a vulnerability, by one of its names, in a component.
type place struct{ name, component string }

func places(s *model.Scan) map[place]struct {
	*model.Vulnerability
	*model.Affected
} {
	out := map[place]struct {
		*model.Vulnerability
		*model.Affected
	}{}
	for _, v := range s.Vulnerabilities {
		for i := range v.Affects {
			for _, n := range append([]string{v.ID}, v.Aliases...) {
				out[place{n, v.Affects[i].Component}] = struct {
					*model.Vulnerability
					*model.Affected
				}{v, &v.Affects[i]}
			}
		}
	}
	return out
}

// keepFindings copies what the plugins found about the vulnerable code, which is not here to look
// at again, if the advisories still speak of the same code. For the others it says so.
func keepFindings(old, scan *model.Scan) {
	was := places(old)
	binaries := map[string]bool{} // locations
	for _, c := range scan.Components {
		if c.Ecosystem == "golang" && c.Type == model.TypeApplication {
			for _, l := range c.Locations {
				binaries[l] = true
			}
		}
	}
	// Known again and again, but never looked at.
	never := slices.ContainsFunc(old.Metadata.Warnings, func(w model.Warning) bool { return w.Plugin == recheckWarning })
	unknown := 0
	for _, v := range scan.Vulnerabilities {
		missed := false
		for i := range v.Affects {
			a := &v.Affects[i]
			found := false
			for _, n := range append([]string{v.ID}, v.Aliases...) {
				if b, ok := was[place{n, a.Component}]; ok && reflect.DeepEqual(a.Imports, b.Imports) {
					a.Linked, found = b.Linked, true
					if x := b.Assessment; x != nil && !strings.HasPrefix(x.Source, vex.SourcePrefix) {
						a.Assessment = x
					}
					found = !never || len(a.Linked) > 0 || a.Assessment != nil
					break
				}
			}
			c := scan.Component(a.Component)
			missed = missed || !found && len(a.Imports) > 0 && c != nil && slices.ContainsFunc(c.Locations, func(l string) bool { return binaries[l] })
		}
		if missed {
			unknown++
		}
	}
	if unknown > 0 {
		scan.Warn(recheckWarning, "", fmt.Sprintf("the vulnerabilities were checked again without the target: whether the vulnerable functions of %d of them are in its Go binaries is not known until the next scan", unknown))
	}
}

// differ reports whether two results of the same components differ in what the comparison leaves
// out: the severities and what was not checked.
func differ(old, scan *model.Scan) bool {
	a, b := summary(old), summary(scan)
	if a == nil || !slices.Equal(a.Unchecked, b.Unchecked) || a.UncheckedComponents != b.UncheckedComponents {
		return true
	}
	was := places(old)
	for p, x := range places(scan) {
		if o, ok := was[p]; ok && o.Severity != x.Severity {
			return true
		}
	}
	return false
}
