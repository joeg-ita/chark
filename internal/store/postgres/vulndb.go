package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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
	return many[vulndb.Record](ctx, q, `SELECT key, data FROM vuln_records WHERE `+ofFeed+` AND key = ANY($2) AND to_at IS NULL`, ecosystem, packages)
}

// ofFeed selects a feed; the one of the NVD is divided by year.
const ofFeed = `(feed = $1 OR $1 = 'nvd' AND feed LIKE 'nvd-%')`

// Exploits implements vulndb.DB.
func (q queries) Exploits(ctx context.Context, cves []string) ([]vulndb.Exploit, error) {
	return q.exploits(ctx, `SELECT key, feed, data FROM vuln_records WHERE key = ANY($1) AND `+aboutCVEs+` AND to_at IS NULL
		UNION ALL SELECT cve, 'epss', json_build_object('score', score, 'percentile', percentile) FROM vuln_epss WHERE cve = ANY($1)
		ORDER BY 1, 2`, cves)
}

const aboutCVEs = `(feed IN ('kev', 'euvd') OR feed LIKE 'nvd-%')`

func (q queries) exploits(ctx context.Context, sql string, args ...any) ([]vulndb.Exploit, error) {
	rows, err := q.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	var out []vulndb.Exploit
	var cve, feed string
	var data []byte
	_, err = pgx.ForEachRow(rows, []any{&cve, &feed, &data}, func() error {
		if len(out) == 0 || out[len(out)-1].CVE != cve {
			out = append(out, vulndb.Exploit{CVE: cve})
		}
		e := &out[len(out)-1]
		if feed == vulndb.EPSS {
			e.Score = &model.EPSS{}
			return json.Unmarshal(data, e.Score)
		}
		return e.Add(feed, data)
	})
	return out, err
}

// asOf is the vulnerability data that was here at a time.
type asOf struct {
	q  queries
	at time.Time
}

// AsOf implements vulndb.DB.
func (q queries) AsOf(at time.Time) vulndb.Data { return asOf{q, at} }

func (a asOf) VulnFeeds(ctx context.Context) ([]vulndb.Feed, error) {
	return many[vulndb.Feed](ctx, a.q, `SELECT DISTINCT ON (feed) feed AS name, '' AS etag, updated_at, least(checked_at, $1) AS checked_at, records
		FROM vuln_loads WHERE at <= $1 ORDER BY feed, at DESC`, a.at)
}

func (a asOf) Advisories(ctx context.Context, ecosystem string, packages []string) ([]vulndb.Record, error) {
	return many[vulndb.Record](ctx, a.q, `SELECT key, data FROM vuln_records WHERE `+ofFeed+` AND key = ANY($2) AND from_at <= $3 AND (to_at IS NULL OR to_at > $3)`, ecosystem, packages, a.at)
}

func (a asOf) Exploits(ctx context.Context, cves []string) ([]vulndb.Exploit, error) {
	return a.q.exploits(ctx, `SELECT key, feed, data FROM vuln_records WHERE key = ANY($1) AND `+aboutCVEs+` AND from_at <= $2 AND (to_at IS NULL OR to_at > $2) ORDER BY 1, 2`, cves, a.at)
}

// TouchFeed implements vulndb.DB.
func (q queries) TouchFeed(ctx context.Context, name string, at time.Time) error {
	return q.tx(ctx, func(q queries) error {
		if err := q.exec(ctx, `UPDATE vuln_feeds SET checked_at = $2 WHERE name = $1`, name, at); err != nil {
			return err
		}
		_, err := q.db.Exec(ctx, `UPDATE vuln_loads l SET checked_at = $2 WHERE feed = $1 AND at = (SELECT max(at) FROM vuln_loads WHERE feed = $1)`, name, at)
		return err
	})
}

// load runs what replaces the data of a feed and returns how many records there are.
func (q queries) load(ctx context.Context, f *vulndb.Feed, fn func(queries) (int64, error)) error {
	return q.tx(ctx, func(q queries) error {
		// Two updates of the same feed go one after the other.
		if _, err := q.db.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, int32(lockVulns), f.Name); err != nil {
			return err
		}
		n, err := fn(q)
		if err != nil {
			return err
		}
		f.Records = n
		return q.exec(ctx, `INSERT INTO vuln_feeds (name, etag, updated_at, checked_at, records) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET etag = excluded.etag, updated_at = excluded.updated_at, checked_at = excluded.checked_at, records = excluded.records`,
			f.Name, f.ETag, f.UpdatedAt, f.CheckedAt, f.Records)
	})
}

// fill copies the rows into a table.
func fill[T any](ctx context.Context, q queries, table string, columns []string, seq iter.Seq2[T, error], row func(T) []any) (int64, error) {
	pull, stop := source(seq, row)
	defer stop()
	var cause error // the database only repeats its text
	n, err := q.db.CopyFrom(ctx, pgx.Identifier{table}, columns, pgx.CopyFromFunc(func() (r []any, err error) { r, cause = pull(); return r, cause }))
	if cause != nil {
		return 0, cause
	}
	return n, err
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

// ReplaceRecords implements vulndb.DB. Only what changed is written: the old versions remain,
// with the time they were replaced.
func (q queries) ReplaceRecords(ctx context.Context, f *vulndb.Feed, records iter.Seq2[vulndb.Record, error]) error {
	if f.Name == vulndb.EPSS {
		return fmt.Errorf("records of %q: %w", f.Name, errors.ErrUnsupported)
	}
	return q.load(ctx, f, func(q queries) (n int64, err error) {
		if _, err := q.db.Exec(ctx, `CREATE TEMPORARY TABLE vuln_new (key text NOT NULL, data json NOT NULL, digest bytea NOT NULL) ON COMMIT DROP`); err != nil {
			return 0, err
		}
		if _, err := fill(ctx, q, "vuln_new", []string{"key", "data", "digest"}, records, func(r vulndb.Record) []any {
			d := sha256.Sum256(r.Data)
			return []any{r.Key, r.Data, d[:]}
		}); err != nil {
			return 0, err
		}
		if _, err := q.db.Exec(ctx, `ANALYZE vuln_new`); err != nil {
			return 0, err
		}
		var at time.Time // not that of the transaction, which may have waited for another one
		if err := q.db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			return 0, err
		}
		if _, err := q.db.Exec(ctx, `UPDATE vuln_records r SET to_at = $2 WHERE feed = $1 AND to_at IS NULL
			AND NOT EXISTS (SELECT FROM vuln_new n WHERE n.key = r.key AND n.digest = r.digest)`, f.Name, at); err != nil {
			return 0, err
		}
		if _, err := q.db.Exec(ctx, `INSERT INTO vuln_records (feed, key, data, digest, from_at)
			SELECT DISTINCT ON (key, digest) $1, key, data, digest, $2::timestamptz FROM vuln_new n
			WHERE NOT EXISTS (SELECT FROM vuln_records r WHERE r.feed = $1 AND r.to_at IS NULL AND r.key = n.key AND r.digest = n.digest)`, f.Name, at); err != nil {
			return 0, err
		}
		if _, err := q.db.Exec(ctx, `DROP TABLE vuln_new`); err != nil { // the transaction may go on
			return 0, err
		}
		if err := q.db.QueryRow(ctx, `SELECT count(*) FROM vuln_records WHERE feed = $1 AND to_at IS NULL`, f.Name).Scan(&n); err != nil {
			return 0, err
		}
		return n, q.exec(ctx, `INSERT INTO vuln_loads (feed, at, updated_at, checked_at, records) VALUES ($1, $2, $3, $4, $5)`, f.Name, at, f.UpdatedAt, f.CheckedAt, n)
	})
}

// ReplaceScores implements vulndb.DB.
func (q queries) ReplaceScores(ctx context.Context, f *vulndb.Feed, scores iter.Seq2[vulndb.Exploit, error]) error {
	if f.Name != vulndb.EPSS {
		return fmt.Errorf("scores of %q: %w", f.Name, errors.ErrUnsupported)
	}
	return q.load(ctx, f, func(q queries) (int64, error) {
		if _, err := q.db.Exec(ctx, `DELETE FROM vuln_epss`); err != nil {
			return 0, err
		}
		return fill(ctx, q, "vuln_epss", []string{"cve", "score", "percentile"}, scores, func(e vulndb.Exploit) []any { return []any{e.CVE, e.Score.Score, e.Score.Percentile} })
	})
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

// AllRecords implements vulndb.Reader.
func (q queries) AllRecords(ctx context.Context, feed string) iter.Seq2[vulndb.Record, error] {
	return stream(ctx, q, pgx.RowToStructByName[vulndb.Record], `SELECT key, data FROM vuln_records WHERE feed = $1 AND to_at IS NULL ORDER BY key, digest`, feed)
}

// AllScores implements vulndb.Reader.
func (q queries) AllScores(ctx context.Context) iter.Seq2[vulndb.Exploit, error] {
	return stream(ctx, q, func(row pgx.CollectableRow) (vulndb.Exploit, error) {
		e := vulndb.Exploit{Score: &model.EPSS{}}
		err := row.Scan(&e.CVE, &e.Score.Score, &e.Score.Percentile)
		return e, err
	}, `SELECT cve, score, percentile FROM vuln_epss ORDER BY cve`)
}
