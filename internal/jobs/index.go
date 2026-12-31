package jobs

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// IndexFormat changes when what is taken from the results does: they are all read again.
const IndexFormat = 3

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
	out.Crypto, out.Trust = cryptoOf(scan), trustOf(scan)
	out.NoCryptography = !slices.ContainsFunc(scan.Metadata.Plugins, func(p model.PluginInfo) bool { return slices.Contains(p.Kinds, plugin.KindCryptoDetector) })
	components := map[key]int{}
	entry := func(c *model.Component) store.IndexedComponent {
		name := fullName(c)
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

func fullName(c *model.Component) string {
	if c.Group != "" {
		return c.Group + ":" + c.Name
	}
	return c.Name
}

// cryptoOf returns the cryptography that is used: what a library only offers is not there.
func cryptoOf(scan *model.Scan) (out []store.IndexedCrypto) {
	users := map[string][]string{}
	for _, r := range scan.Relationships {
		if r.Type == model.RelUses && scan.Component(r.From) != nil {
			users[r.To] = append(users[r.To], r.From)
		}
	}
	quantum := map[string]string{}
	for _, a := range pqc.Assess(scan, nil).Assets { // what a quantum computer breaks does not depend on the profiles
		quantum[a.Asset] = a.Quantum
	}
	type key [9]string
	rows := map[key]int{}
	for _, a := range scan.CryptoAssets {
		if len(a.Evidence) == 0 || len(users[a.ID]) == 0 {
			continue
		}
		e := store.IndexedCrypto{Type: a.AssetType, Name: clean(a.Name, 300), Quantum: quantum[a.ID], Development: a.Properties[model.PropTest] != ""}
		algorithm := a.Algorithm
		of := func(id string) {
			if k := scan.Asset(id); k != nil {
				e.Algorithm, algorithm = clean(k.Name, 100), k.Algorithm
			}
		}
		switch {
		case a.Certificate != nil:
			e.Fingerprint = strings.ToLower(clean(a.Certificate.SHA256, 100))
			of(a.Certificate.PublicKey)
		case a.Material != nil:
			e.Fingerprint = strings.ToLower(clean(a.Material.Fingerprint, 100))
			of(a.Material.Algorithm)
		}
		for _, n := range []string{e.Name, e.Algorithm, family(algorithm)} {
			if n = strings.ToLower(n); n != "" && !slices.Contains(e.Names, n) {
				e.Names = append(e.Names, n)
			}
		}
		for _, ev := range a.Evidence {
			row := e
			row.Places, row.Linked = 1, ev.Context == model.EvidenceLinked
			if c := scan.Component(pqc.User(scan, ev, users[a.ID])); c != nil && c.ID != scan.Metadata.Target.Root {
				row.Component, row.Version = clean(fullName(c), 300), clean(c.Version, 100)
				row.Development = row.Development || c.Scope == model.ScopeExcluded
			}
			if c := scan.Component(ev.Library); c != nil {
				row.Library, row.LibraryVersion = clean(fullName(c), 300), clean(c.Version, 100)
			}
			k := key{row.Type, row.Name, row.Algorithm, row.Quantum, row.Fingerprint, row.Component, row.Version, row.Library, row.LibraryVersion}
			i, ok := rows[k]
			if !ok {
				rows[k] = len(out)
				out = append(out, row)
				continue
			}
			old := &out[i]
			old.Places++
			old.Linked, old.Development = old.Linked && row.Linked, old.Development && row.Development
		}
	}
	return out
}

func family(a *model.Algorithm) string {
	if a == nil {
		return ""
	}
	return clean(a.Family, 100)
}

// trustOf returns the certificates and the keys of a result, without the secret ones: of those
// that are symmetric nobody has the other half.
func trustOf(scan *model.Scan) (out []store.IndexedTrust) {
	hexadecimal := func(s string) string { return strings.ToLower(clean(s, 200)) }
	bytes := func(b []byte) []byte { return b[:min(len(b), 4096)] }
	for _, a := range scan.CryptoAssets {
		if len(a.Evidence) == 0 {
			continue
		}
		t := store.IndexedTrust{Asset: clean(a.ID, 100), Name: clean(a.Name, 300), Location: clean(a.Evidence[0].Location, 1000), Places: len(a.Evidence),
			Development: a.Properties[model.PropTest] != ""}
		algorithm := ""
		switch c, m := a.Certificate, a.Material; {
		case c != nil:
			t.Role, t.Key, t.Certificate, algorithm = store.TrustCertificate, hexadecimal(c.KeyFingerprint), hexadecimal(c.SHA256), c.PublicKey
			t.Subject, t.Issuer, t.KeyID, t.IssuerKeyID, t.CA = clean(c.Subject, 1000), clean(c.Issuer, 1000), hexadecimal(c.KeyID), hexadecimal(c.IssuerKeyID), c.CA
			if !c.NotAfter.IsZero() {
				t.NotAfter = &c.NotAfter
			}
			if p := c.Proof; p != nil {
				t.Proof = model.CertificateProof{Key: bytes(p.Key), Scheme: clean(p.Scheme, 50), Hash: clean(p.Hash, 50), Digest: bytes(p.Digest), Signature: bytes(p.Signature)}
			}
		case m != nil && (m.Type == model.MaterialPrivateKey || m.Type == model.MaterialPublicKey):
			t.Role, t.Key, t.Encrypted, algorithm = store.TrustPublic, hexadecimal(m.Fingerprint), m.Encrypted, m.Algorithm
			if m.Type == model.MaterialPrivateKey {
				t.Role = store.TrustPrivate
			}
		default:
			continue
		}
		t.Quantum = model.QuantumUnknown
		if k := scan.Asset(algorithm); k != nil {
			t.Algorithm, t.Quantum = clean(k.Name, 100), pqc.Quantum(k)
		}
		out = append(out, t)
	}
	return out
}
