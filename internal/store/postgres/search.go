package postgres

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/model"
)

// current joins each target t with its last result.
const current = ` JOIN LATERAL (SELECT id FROM scans WHERE target_id = t.id AND status = 'succeeded' AND NOT options ? 'asOf'` + newest + `) cur ON true`

func (q queries) ClaimIndex(ctx context.Context, format int) (store.Scan, error) {
	return one[store.Scan](ctx, q, `SELECT `+scanCols+` FROM scans WHERE id = (
		SELECT s.id FROM projects p JOIN targets t ON t.project_id = p.id`+current+` JOIN scans s ON s.id = cur.id
			LEFT JOIN scan_index x ON x.target_id = t.id
		WHERE p.archived_at IS NULL AND (x.scan_id IS DISTINCT FROM s.id OR x.format <> $1) LIMIT 1 FOR UPDATE OF s SKIP LOCKED)`, format)
}

func (q queries) SetIndex(ctx context.Context, sc store.Scan, x store.ScanIndex) error {
	return q.tx(ctx, func(q queries) error {
		// The row is locked until the end: two servers cannot write the same target together.
		if err := q.exec(ctx, `INSERT INTO scan_index (target_id, scan_id, format, readable, unchecked, no_cryptography) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (target_id) DO UPDATE SET scan_id = excluded.scan_id, format = excluded.format, readable = excluded.readable, unchecked = excluded.unchecked,
				no_cryptography = excluded.no_cryptography`,
			sc.TargetID, sc.ID, x.Format, x.Readable, x.Unchecked, x.NoCryptography); err != nil {
			return err
		}
		for _, t := range []string{"index_components", "index_vulnerabilities", "index_crypto", "index_trust"} {
			if _, err := q.db.Exec(ctx, `DELETE FROM `+t+` WHERE target_id = $1`, sc.TargetID); err != nil {
				return translate(err)
			}
		}
		// In the binary format of COPY the ID must be of its own type.
		var id [16]byte
		if err := q.db.QueryRow(ctx, `SELECT $1::uuid`, sc.TargetID).Scan(&id); err != nil {
			return translate(err)
		}
		if _, err := q.db.CopyFrom(ctx, pgx.Identifier{"index_components"}, []string{"target_id", "ecosystem", "name", "version", "short", "purl", "development"},
			pgx.CopyFromSlice(len(x.Components), func(i int) ([]any, error) {
				c := x.Components[i]
				return []any{id, c.Ecosystem, c.Name, c.Version, c.Short, c.PURL, c.Development}, nil
			})); err != nil {
			return translate(err)
		}
		if _, err := q.db.CopyFrom(ctx, pgx.Identifier{"index_crypto"},
			[]string{"target_id", "type", "name", "algorithm", "quantum", "fingerprint", "component", "version", "library", "library_version", "names", "places", "linked", "development"},
			pgx.CopyFromSlice(len(x.Crypto), func(i int) ([]any, error) {
				c := x.Crypto[i]
				return []any{id, c.Type, c.Name, c.Algorithm, c.Quantum, c.Fingerprint, c.Component, c.Version, c.Library, c.LibraryVersion, list(c.Names), c.Places, c.Linked, c.Development}, nil
			})); err != nil {
			return translate(err)
		}
		if _, err := q.db.CopyFrom(ctx, pgx.Identifier{"index_trust"},
			append([]string{"target_id"}, append(strings.Split(trustCols, ", "), "spki", "scheme", "hash", "digest", "signature")...),
			pgx.CopyFromSlice(len(x.Trust), func(i int) ([]any, error) {
				t := x.Trust[i]
				return []any{id, t.Asset, t.Role, t.Key, t.Certificate, t.Name, t.Algorithm, t.Quantum, t.Subject, t.Issuer, t.KeyID, t.IssuerKeyID, t.CA, t.NotAfter,
					t.Location, t.Places, t.Encrypted, t.Development, blob(t.Proof.Key), t.Proof.Scheme, t.Proof.Hash, blob(t.Proof.Digest), blob(t.Proof.Signature)}, nil
			})); err != nil {
			return translate(err)
		}
		_, err := q.db.CopyFrom(ctx, pgx.Identifier{"index_vulnerabilities"},
			[]string{"target_id", "id", "ecosystem", "component", "version", "names", "severity", "exploited", "fixed", "development", "status"},
			pgx.CopyFromSlice(len(x.Vulnerabilities), func(i int) ([]any, error) {
				v := x.Vulnerabilities[i]
				return []any{id, v.ID, v.Ecosystem, v.Component, v.Version, append([]string{}, v.Names...), v.Severity, v.Exploited, append([]string{}, v.Fixed...), v.Development, v.Status}, nil
			}))
		return translate(err)
	})
}

// visible is the condition on projects p; $1 and $2 are a store.Scope.
const visible = ` p.archived_at IS NULL AND ($1::boolean OR p.id = ANY($2::text[]::uuid[])) `

func (q queries) SearchCoverage(ctx context.Context, in store.Scope, format int) (store.Coverage, error) {
	return one[store.Coverage](ctx, q, `SELECT count(*) AS targets, count(*) FILTER (WHERE x.scan_id IS DISTINCT FROM cur.id OR x.format <> $3 OR NOT x.readable) AS not_indexed,
			count(*) FILTER (WHERE x.readable AND x.unchecked) AS unchecked,
			count(*) FILTER (WHERE x.readable AND x.no_cryptography) AS no_cryptography
		FROM projects p JOIN targets t ON t.project_id = p.id`+current+` LEFT JOIN scan_index x ON x.target_id = t.id WHERE`+visible,
		in.All, list(in.Projects), format)
}

func blob(b []byte) []byte { return append([]byte{}, b...) } // not NULL

func list(s []string) []string { return append([]string{}, s...) } // not NULL

// like turns the wildcard * into the one of LIKE.
func like(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`, `*`, `%`).Replace(strings.ToLower(s))
}

const (
	matchCols = `p.slug AS project, p.name AS project_name, t.slug AS target, t.name AS target_name, x.scan_id::text AS scan_id, `
	indexed   = ` JOIN scan_index x ON x.target_id = c.target_id JOIN targets t ON t.id = c.target_id JOIN projects p ON p.id = t.project_id WHERE` + visible
	// $3 is the name, $4 the ecosystem.
	named = ` AND (lower(c.name) LIKE $3 OR lower(c.short) LIKE $3) AND ($4 = '' OR c.ecosystem = $4) `
)

func (q queries) ComponentVersions(ctx context.Context, in store.Scope, c store.ComponentQuery, limit int) ([]store.PackageVersion, error) {
	return many[store.PackageVersion](ctx, q, `SELECT c.ecosystem, c.version, count(*)::int AS count FROM index_components c`+indexed+named+`
		GROUP BY c.ecosystem, c.version ORDER BY c.ecosystem, c.version LIMIT $5`, in.All, list(in.Projects), like(c.Name), c.Ecosystem, limit)
}

func (q queries) SearchComponents(ctx context.Context, in store.Scope, c store.ComponentQuery, after []string, limit int) ([]store.ComponentMatch, error) {
	var ecosystems, versions []string
	for _, v := range c.Versions {
		ecosystems, versions = append(ecosystems, v.Ecosystem), append(versions, v.Version)
	}
	return many[store.ComponentMatch](ctx, q, `SELECT `+matchCols+`c.ecosystem, c.name AS component, c.version, c.development, c.purl FROM index_components c`+indexed+named+`
		AND ($5 OR (c.ecosystem, c.version) IN (SELECT * FROM unnest($6::text[], $7::text[])))
		AND (cardinality($8::text[]) = 0 OR ARRAY[p.slug, t.slug, c.ecosystem, c.name, c.version] COLLATE "C" > $8)
		ORDER BY ARRAY[p.slug, t.slug, c.ecosystem, c.name, c.version] COLLATE "C" LIMIT $9`,
		in.All, list(in.Projects), like(c.Name), c.Ecosystem, c.Versions == nil, list(ecosystems), list(versions), list(after), store.Page{Limit: limit}.Size())
}

func (q queries) SearchVulnerabilities(ctx context.Context, in store.Scope, v store.VulnerabilityQuery, after []string, limit int) ([]store.VulnerabilityMatch, error) {
	return many[store.VulnerabilityMatch](ctx, q, `SELECT `+matchCols+`c.ecosystem, c.component, c.version, c.development, c.id, c.severity, c.exploited, c.fixed, c.status
		FROM index_vulnerabilities c`+indexed+` AND ($3 = '' OR c.names @> ARRAY[lower($3)]) AND (cardinality($4::text[]) = 0 OR c.severity = ANY($4)) AND (c.exploited OR NOT $5)
		AND (cardinality($6::text[]) = 0 OR ARRAY[p.slug, t.slug, c.id, c.ecosystem, c.component, c.version] COLLATE "C" > $6)
		ORDER BY ARRAY[p.slug, t.slug, c.id, c.ecosystem, c.component, c.version] COLLATE "C" LIMIT $7`,
		in.All, list(in.Projects), v.ID, list(v.Severities), v.Exploited, list(after), store.Page{Limit: limit}.Size())
}

func (q queries) SearchCrypto(ctx context.Context, in store.Scope, c store.CryptoQuery, after []string, limit int) ([]store.CryptoMatch, error) {
	const key = `ARRAY[p.slug, t.slug, c.type, c.name, c.algorithm, c.quantum, c.fingerprint, c.component, c.version, c.library, c.library_version] COLLATE "C"`
	return many[store.CryptoMatch](ctx, q, `SELECT `+matchCols+`'' AS ecosystem, c.component, c.version, c.development, c.type, c.name, c.algorithm, c.quantum, c.fingerprint,
			c.library, c.library_version, c.places, c.linked
		FROM index_crypto c`+indexed+` AND ($3 = '' OR EXISTS (SELECT FROM unnest(c.names) n WHERE n LIKE $3)) AND ($4 = '' OR c.type = $4) AND ($5 = '' OR c.quantum = $5)
		AND ($6 = '' OR c.fingerprint = $6) AND ($7 = '' OR lower(c.library) LIKE $7 OR lower(c.library) LIKE '%:' || $7)
		AND (cardinality($8::text[]) = 0 OR `+key+` > $8) ORDER BY `+key+` LIMIT $9`,
		in.All, list(in.Projects), like(c.Name), c.Type, c.Quantum, strings.ToLower(c.Fingerprint), like(c.Library), list(after), store.Page{Limit: limit}.Size())
}

const trustCols = "asset, role, key, certificate, name, algorithm, quantum, subject, issuer, key_id, issuer_key_id, ca, not_after, location, places, encrypted, development"

func (q queries) Trust(ctx context.Context, in store.Scope, limit int) ([]store.TrustMatch, error) {
	return many[store.TrustMatch](ctx, q, `SELECT `+matchCols+`c.`+strings.ReplaceAll(trustCols, ", ", ", c.")+` FROM index_trust c`+indexed+`
		ORDER BY p.slug COLLATE "C", t.slug COLLATE "C", c.asset COLLATE "C" LIMIT $3`, in.All, list(in.Projects), limit)
}

func (q queries) TrustProofs(ctx context.Context, in store.Scope, certificates []string) (map[string]model.CertificateProof, error) {
	type row struct {
		Certificate string `db:"certificate"`
		Key         []byte `db:"spki"`
		Scheme      string `db:"scheme"`
		Hash        string `db:"hash"`
		Digest      []byte `db:"digest"`
		Signature   []byte `db:"signature"`
	}
	rows, err := many[row](ctx, q, `SELECT DISTINCT ON (c.certificate) c.certificate, c.spki, c.scheme, c.hash, c.digest, c.signature FROM index_trust c`+indexed+`
		AND c.certificate = ANY($3::text[]) AND c.certificate <> '' AND length(c.spki) > 0 ORDER BY c.certificate, c.target_id`, in.All, list(in.Projects), list(certificates))
	out := make(map[string]model.CertificateProof, len(rows))
	for _, r := range rows {
		out[r.Certificate] = model.CertificateProof{Key: r.Key, Scheme: r.Scheme, Hash: r.Hash, Digest: r.Digest, Signature: r.Signature}
	}
	return out, err
}
