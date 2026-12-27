package postgres

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/pkg/model"
)

var (
	_ vulndb.DB     = (*Store)(nil)
	_ vulndb.Reader = (*Store)(nil)
)

// VulnFeeds implements vulndb.DB.
func (q queries) VulnFeeds(ctx context.Context) ([]vulndb.Feed, error) {
	return many[vulndb.Feed](ctx, q, `SELECT name, etag, updated_at, checked_at, records FROM vuln_feeds ORDER BY name`)
}

// Advisories implements vulndb.DB.
func (q queries) Advisories(ctx context.Context, ecosystem string, packages []string) ([]vulndb.Record, error) {
	return many[vulndb.Record](ctx, q, `SELECT package, data FROM vuln_advisories WHERE ecosystem = $1 AND package = ANY($2)`, ecosystem, packages)
}

// Exploits implements vulndb.DB.
func (q queries) Exploits(ctx context.Context, cves []string) ([]vulndb.Exploit, error) {
	rows, err := q.db.Query(ctx, `SELECT coalesce(k.cve, e.cve), k.added, k.due, k.ransomware, e.score, e.percentile
		FROM (SELECT * FROM vuln_kev WHERE cve = ANY($1)) k FULL JOIN (SELECT * FROM vuln_epss WHERE cve = ANY($1)) e ON e.cve = k.cve`, cves)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (vulndb.Exploit, error) {
		var out vulndb.Exploit
		var added, due *string
		var ransomware *bool
		var score, percentile *float64
		if err := row.Scan(&out.CVE, &added, &due, &ransomware, &score, &percentile); err != nil {
			return out, err
		}
		if added != nil {
			out.KEV = &model.Exploited{Added: *added, Due: *due, Ransomware: *ransomware}
		}
		if score != nil {
			out.Score = &model.EPSS{Score: *score, Percentile: *percentile}
		}
		return out, nil
	})
}

// TouchFeed implements vulndb.DB.
func (q queries) TouchFeed(ctx context.Context, name string, at time.Time) error {
	return q.exec(ctx, `UPDATE vuln_feeds SET checked_at = $2 WHERE name = $1`, name, at)
}

// replace empties a table with del and copies the rows into it.
func (q queries) replace(ctx context.Context, f *vulndb.Feed, del string, args []any, table string, columns []string, next func() ([]any, error)) error {
	var cause error // the database only repeats its text
	rows := func() (row []any, err error) { row, cause = next(); return row, cause }
	return q.tx(ctx, func(q queries) error {
		// Two updates of the same feed go one after the other.
		if _, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, int32(lockVulns), f.Name); err != nil {
			return err
		}
		if _, err := q.db.Exec(ctx, del, args...); err != nil {
			return err
		}
		n, err := q.db.CopyFrom(ctx, pgx.Identifier{table}, columns, pgx.CopyFromFunc(rows))
		if cause != nil {
			return cause
		}
		if err != nil {
			return err
		}
		f.Records = n
		return q.exec(ctx, `INSERT INTO vuln_feeds (name, etag, updated_at, checked_at, records) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET etag = excluded.etag, updated_at = excluded.updated_at, checked_at = excluded.checked_at, records = excluded.records`,
			f.Name, f.ETag, f.UpdatedAt, f.CheckedAt, f.Records)
	})
}

// source turns a sequence into what CopyFrom reads.
func source[T any](seq iter.Seq2[T, error], row func(T) []any) (next func() ([]any, error), stop func()) {
	pull, stop := iter.Pull2(seq)
	return func() ([]any, error) {
		v, err, ok := pull()
		if !ok || err != nil {
			return nil, err
		}
		return row(v), nil
	}, stop
}

// ReplaceAdvisories implements vulndb.DB.
func (q queries) ReplaceAdvisories(ctx context.Context, f *vulndb.Feed, records iter.Seq2[vulndb.Record, error]) error {
	next, stop := source(records, func(r vulndb.Record) []any { return []any{f.Name, r.Package, r.Data} })
	defer stop()
	return q.replace(ctx, f, `DELETE FROM vuln_advisories WHERE ecosystem = $1`, []any{f.Name}, "vuln_advisories", []string{"ecosystem", "package", "data"}, next)
}

// ReplaceExploits implements vulndb.DB.
func (q queries) ReplaceExploits(ctx context.Context, f *vulndb.Feed, exploits iter.Seq2[vulndb.Exploit, error]) error {
	table, columns := "vuln_epss", []string{"cve", "score", "percentile"}
	row := func(e vulndb.Exploit) []any { return []any{e.CVE, e.Score.Score, e.Score.Percentile} }
	switch f.Name {
	case vulndb.EPSS:
	case vulndb.KEV:
		table, columns = "vuln_kev", []string{"cve", "added", "due", "ransomware"}
		row = func(e vulndb.Exploit) []any { return []any{e.CVE, e.KEV.Added, e.KEV.Due, e.KEV.Ransomware} }
	default:
		return fmt.Errorf("feed %q: %w", f.Name, errors.ErrUnsupported)
	}
	next, stop := source(exploits, row)
	defer stop()
	return q.replace(ctx, f, `DELETE FROM `+table, nil, table, columns, next)
}

// ReadVulns gives a view of the vulnerability data that an update does not change meanwhile.
func (s *Store) ReadVulns(ctx context.Context, fn func(vulndb.Reader) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { return fn(queries{tx}) })
}

// stream reads the rows one at a time.
func stream[T any](ctx context.Context, q queries, scan pgx.RowToFunc[T], sql string, args ...any) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		rows, err := q.db.Query(ctx, sql, args...)
		if err != nil {
			yield(zero, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scan(rows)
			if !yield(v, err) || err != nil {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(zero, err)
		}
	}
}

// AllAdvisories implements vulndb.Reader.
func (q queries) AllAdvisories(ctx context.Context, ecosystem string) iter.Seq2[vulndb.Record, error] {
	return stream(ctx, q, pgx.RowToStructByName[vulndb.Record], `SELECT package, data FROM vuln_advisories WHERE ecosystem = $1 ORDER BY package, data->>'id'`, ecosystem)
}

// AllExploits implements vulndb.Reader.
func (q queries) AllExploits(ctx context.Context, feed string) iter.Seq2[vulndb.Exploit, error] {
	if feed == vulndb.KEV {
		return stream(ctx, q, func(row pgx.CollectableRow) (vulndb.Exploit, error) {
			e := vulndb.Exploit{KEV: &model.Exploited{}}
			err := row.Scan(&e.CVE, &e.KEV.Added, &e.KEV.Due, &e.KEV.Ransomware)
			return e, err
		}, `SELECT cve, added, due, ransomware FROM vuln_kev ORDER BY cve`)
	}
	return stream(ctx, q, func(row pgx.CollectableRow) (vulndb.Exploit, error) {
		e := vulndb.Exploit{Score: &model.EPSS{}}
		err := row.Scan(&e.CVE, &e.Score.Score, &e.Score.Percentile)
		return e, err
	}, `SELECT cve, score, percentile FROM vuln_epss ORDER BY cve`)
}
