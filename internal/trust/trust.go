// Package trust joins the certificates and the keys of many targets: who shares a key, who signed
// what, and in which order the keys can be replaced without breaking those that rely on them. It
// knows only what is in the scans: not the keys of an HSM, nor what is exchanged on the network.
package trust

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// Actions of the steps.
const (
	Accept  = "accept"
	Replace = "replace"
	Retire  = "retire"
)

// maxIssuers is how many keys are tried for a certificate: many with the same name are made on
// purpose.
const maxIssuers = 20

// maxChecks is how many signatures are checked for a map. Usually it is one for each certificate.
var maxChecks = 20_000

// Options select the groups.
type Options struct {
	Project     string // only the groups with a key of this project
	Fingerprint string // only the group of this key or certificate
	All         bool   // also those with nothing to coordinate, and the files of the tests
	Max         int    // how many groups
}

// Proofs reads what it takes to check some certificates.
type Proofs func(certificates []string) (map[string]model.CertificateProof, error)

type certificate struct {
	store.IndexedTrust
	issuers []*certificate // that could have signed it
}

// Map builds the map.
func Map(rows []store.TrustMatch, proofs Proofs, o Options) (api.TrustMap, error) {
	out := api.TrustMap{Groups: []api.TrustGroup{}}
	keys := map[string]*api.TrustKey{}
	certs := map[string]*certificate{}
	old := map[string]bool{}
	for _, r := range rows {
		if r.Development && !o.All {
			continue
		}
		if r.Key == "" {
			switch r.Role {
			case store.TrustPrivate:
				out.UnknownKeys++
			case store.TrustCertificate:
				old[r.Project+"/"+r.Target] = true
			}
			continue
		}
		add(keys, r)
		if r.Certificate != "" && certs[r.Certificate] == nil {
			certs[r.Certificate] = &certificate{IndexedTrust: r.IndexedTrust}
		}
	}
	out.ScanAgain = len(old)
	links, unchecked, err := link(certs, proofs)
	if err != nil {
		return out, err
	}
	out.Unchecked = unchecked
	for _, k := range keys {
		finish(k)
	}
	for _, g := range groups(keys, links) {
		switch {
		case o.Fingerprint != "" && !has(g, o.Fingerprint), o.Project != "" && !in(g, o.Project):
		case o.Fingerprint == "" && !o.All && !coordinated(g):
			out.Hidden++
		default:
			g.Order = order(g)
			out.Groups = append(out.Groups, g)
		}
	}
	slices.SortFunc(out.Groups, compare)
	if o.Max > 0 && len(out.Groups) > o.Max {
		out.More = len(out.Groups) - o.Max
		out.Groups = out.Groups[:o.Max]
	}
	return out, nil
}

// add records that a target has a key.
func add(keys map[string]*api.TrustKey, r store.TrustMatch) {
	k := keys[r.Key]
	if k == nil {
		k = &api.TrustKey{Fingerprint: r.Key, Algorithm: r.Algorithm, Quantum: r.Quantum}
		keys[r.Key] = k
	}
	if r.Role == store.TrustCertificate {
		if !slices.ContainsFunc(k.Certificates, func(c api.TrustCertificate) bool { return c.Fingerprint == r.Certificate }) {
			k.Certificates = append(k.Certificates, api.TrustCertificate{Fingerprint: r.Certificate, Subject: r.Subject, Issuer: r.Issuer, NotAfter: r.NotAfter, CA: r.CA})
		}
		// The name of the certificate of an authority, of which others may have one too.
		if k.Name == "" || r.Name < k.Name {
			k.Name = r.Name
		}
	}
	private := r.Role == store.TrustPrivate
	h := api.TrustHolder{SearchPlace: api.SearchPlace{Project: r.Project, ProjectName: r.ProjectName, Target: r.Target, TargetName: r.TargetName, Scan: r.ScanID},
		Private: private, Encrypted: r.Encrypted, Location: r.Location, Places: r.Places, Development: r.Development}
	// The rows of a target are together.
	if n := len(k.Holders); n == 0 || k.Holders[n-1].SearchPlace != h.SearchPlace {
		k.Holders = append(k.Holders, h)
		return
	}
	x := &k.Holders[len(k.Holders)-1]
	x.Places += h.Places
	x.Development = x.Development && h.Development
	if private { // there is one for each target
		x.Private, x.Encrypted, x.Location = true, h.Encrypted, h.Location
	}
}

func finish(k *api.TrustKey) {
	if k.Name == "" {
		k.Name = strings.TrimSpace(k.Algorithm + " key")
	}
	slices.SortFunc(k.Certificates, func(a, b api.TrustCertificate) int { return strings.Compare(a.Fingerprint, b.Fingerprint) })
	n := 0
	for _, h := range k.Holders {
		if h.Private {
			n++
		}
	}
	k.Shared = n > 1
}

// link finds who signed each certificate. A signature that can be checked decides; without one,
// the names must leave a single authority. unchecked counts the certificates after maxChecks.
func link(certs map[string]*certificate, proofs Proofs) (out []api.TrustLink, unchecked int, err error) {
	bySubject, byID := map[string][]*certificate{}, map[string][]*certificate{}
	sorted := slices.Sorted(maps.Keys(certs))
	for _, id := range sorted {
		c := certs[id]
		bySubject[c.Subject] = append(bySubject[c.Subject], c)
		if c.KeyID != "" {
			byID[c.KeyID] = append(byID[c.KeyID], c)
		}
	}
	var wanted []string
	for _, id := range sorted {
		c := certs[id]
		if c.Issuer == c.Subject && (c.IssuerKeyID == "" || c.IssuerKeyID == c.KeyID) {
			continue // it signs itself
		}
		seen := map[string]bool{c.Key: true}
		for _, from := range [][]*certificate{byID[c.IssuerKeyID], bySubject[c.Issuer]} {
			for _, i := range from {
				if !seen[i.Key] && len(c.issuers) < maxIssuers {
					seen[i.Key] = true
					c.issuers = append(c.issuers, i)
					wanted = append(wanted, i.Certificate)
				}
			}
		}
		if len(c.issuers) > 0 {
			wanted = append(wanted, id)
		}
	}
	if len(wanted) == 0 {
		return nil, 0, nil
	}
	slices.Sort(wanted)
	proof, err := proofs(slices.Compact(wanted))
	if err != nil {
		return nil, 0, err
	}
	checks := 0
	for _, id := range sorted {
		c := certs[id]
		if checks += len(c.issuers); checks > maxChecks && len(c.issuers) > 0 {
			unchecked++
			continue
		}
		var likely []*certificate
		found := ""
		for _, i := range c.issuers {
			ok, known := signedBy(proof[id], proof[i.Certificate])
			if ok {
				found = i.Key
				break
			}
			if !known && i.CA && i.Subject == c.Issuer && (c.IssuerKeyID == "" || i.KeyID == "" || c.IssuerKeyID == i.KeyID) {
				likely = append(likely, i)
			}
		}
		switch {
		case found != "":
			out = append(out, api.TrustLink{Issuer: found, Subject: c.Key, Certificate: id, Verified: true})
		case len(likely) == 1:
			out = append(out, api.TrustLink{Issuer: likely[0].Key, Subject: c.Key, Certificate: id})
		}
	}
	return out, unchecked, nil
}

// groups puts together the keys that are linked, in any number of steps.
func groups(keys map[string]*api.TrustKey, links []api.TrustLink) (out []api.TrustGroup) {
	parent := map[string]string{}
	var root func(k string) string
	root = func(k string) string {
		for parent[k] != "" {
			if up := parent[parent[k]]; up != "" {
				parent[k] = up
			}
			k = parent[k]
		}
		return k
	}
	for _, l := range links {
		if a, b := root(l.Issuer), root(l.Subject); a != b {
			parent[b] = a
		}
	}
	at := map[string]int{}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		r := root(k)
		i, ok := at[r]
		if !ok {
			i = len(out)
			at[r] = i
			out = append(out, api.TrustGroup{})
		}
		out[i].Keys = append(out[i].Keys, *keys[k])
	}
	for _, l := range links {
		g := &out[at[root(l.Issuer)]]
		g.Links = append(g.Links, l)
	}
	for i := range out {
		sortKeys(&out[i])
	}
	return out
}

// sortKeys puts who signs before what it signs.
func sortKeys(g *api.TrustGroup) {
	at := map[string]int{}
	for n, level := range levels(g, func(api.TrustKey) bool { return true }) {
		for _, k := range level {
			at[k] = n
		}
	}
	slices.SortStableFunc(g.Keys, func(a, b api.TrustKey) int {
		return cmp.Or(cmp.Compare(at[a.Fingerprint], at[b.Fingerprint]), strings.Compare(a.Name, b.Name))
	})
}

// levels returns the keys that satisfy a condition: each level is signed only by those before.
// The authorities that sign each other are in the same one.
func levels(g *api.TrustGroup, ok func(api.TrustKey) bool) (out [][]string) {
	signers := map[string][]string{}
	var sorted []string
	for _, k := range g.Keys {
		if ok(k) {
			signers[k.Fingerprint] = []string{}
			sorted = append(sorted, k.Fingerprint)
		}
	}
	for _, l := range g.Links {
		if signers[l.Issuer] != nil && signers[l.Subject] != nil {
			signers[l.Subject] = append(signers[l.Subject], l.Issuer)
		}
	}
	slices.Sort(sorted)
	// Tarjan: a set of keys that sign each other comes after the sets that sign it.
	index, low, level := map[string]int{}, map[string]int{}, map[string]int{}
	var stack []string
	open := map[string]bool{}
	var visit func(k string)
	visit = func(k string) {
		index[k] = len(index) + 1
		low[k] = index[k]
		stack = append(stack, k)
		open[k] = true
		for _, s := range signers[k] {
			if index[s] == 0 {
				visit(s)
				low[k] = min(low[k], low[s])
			} else if open[s] {
				low[k] = min(low[k], index[s])
			}
		}
		if low[k] != index[k] {
			return
		}
		at := len(stack) - 1
		for stack[at] != k {
			at--
		}
		set, n := stack[at:], 0
		for _, m := range set {
			for _, s := range signers[m] {
				if !open[s] || index[s] < index[k] { // not of the set: it has its level
					n = max(n, level[s]+1)
				}
			}
		}
		for _, m := range set {
			delete(open, m)
			level[m] = n
		}
		for len(out) <= n {
			out = append(out, nil)
		}
		out[n] = append(out[n], set...)
		stack = stack[:at]
	}
	for _, k := range sorted {
		if index[k] == 0 {
			visit(k)
		}
	}
	for _, l := range out {
		slices.Sort(l)
	}
	return out
}

// order says how to replace the keys of a group. Who trusts them must know the new ones first:
// it is not said whether a certificate is there to check others or only to be sent along.
func order(g api.TrustGroup) (out []api.TrustStep) {
	replace := func(k api.TrustKey) bool {
		return k.Quantum == model.QuantumVulnerable || k.Quantum == model.QuantumWeak
	}
	byID := map[string]api.TrustKey{}
	// places returns the targets that have some keys, and the keys that none has.
	places := func(keys []string, private bool) (in []api.SearchPlace, found, missing []string) {
		seen := map[api.SearchPlace]bool{}
		for _, k := range keys {
			held := false
			for _, h := range byID[k].Holders {
				if h.Private == private && !h.Development {
					held = true
					if !seen[h.SearchPlace] {
						seen[h.SearchPlace] = true
						in = append(in, h.SearchPlace)
					}
				}
			}
			if held {
				found = append(found, k)
			} else {
				missing = append(missing, k)
			}
		}
		slices.SortFunc(in, func(a, b api.SearchPlace) int {
			return cmp.Or(strings.Compare(a.Project, b.Project), strings.Compare(a.Target, b.Target))
		})
		return in, found, missing
	}
	var weak []string
	for _, k := range g.Keys {
		byID[k.Fingerprint] = k
		if replace(k) {
			weak = append(weak, k.Fingerprint)
		}
	}
	trusting, trusted, _ := places(weak, false)
	if len(trusted) > 0 {
		out = append(out, api.TrustStep{Action: Accept, Keys: trusted, Places: trusting})
	}
	for _, level := range levels(&g, replace) {
		s := api.TrustStep{Action: Replace, Keys: level}
		s.Places, _, s.Missing = places(level, true)
		out = append(out, s)
	}
	if len(trusted) > 0 {
		out = append(out, api.TrustStep{Action: Retire, Keys: trusted, Places: trusting})
	}
	return out
}

func has(g api.TrustGroup, fingerprint string) bool {
	return slices.ContainsFunc(g.Keys, func(k api.TrustKey) bool {
		return k.Fingerprint == fingerprint || slices.ContainsFunc(k.Certificates, func(c api.TrustCertificate) bool { return c.Fingerprint == fingerprint })
	})
}

func in(g api.TrustGroup, project string) bool {
	return slices.ContainsFunc(g.Keys, func(k api.TrustKey) bool {
		return slices.ContainsFunc(k.Holders, func(h api.TrustHolder) bool { return h.Project == project })
	})
}

func targets(g api.TrustGroup) int {
	seen := map[string]bool{}
	for _, k := range g.Keys {
		for _, h := range k.Holders {
			seen[h.Project+"/"+h.Target] = true
		}
	}
	return len(seen)
}

func private(g api.TrustGroup) bool {
	return slices.ContainsFunc(g.Keys, func(k api.TrustKey) bool {
		return slices.ContainsFunc(k.Holders, func(h api.TrustHolder) bool { return h.Private })
	})
}

func shared(g api.TrustGroup) bool {
	return slices.ContainsFunc(g.Keys, func(k api.TrustKey) bool { return k.Shared })
}

// coordinated tells whether more targets must agree: they have the same keys or the keys of a
// chain, and it is not only that of a public authority, with nothing that it signed.
func coordinated(g api.TrustGroup) bool {
	if targets(g) < 2 || private(g) {
		return targets(g) > 1
	}
	authorities := map[string]bool{}
	for _, k := range g.Keys {
		for _, c := range k.Certificates {
			authorities[c.Fingerprint] = c.CA
		}
	}
	return slices.ContainsFunc(g.Links, func(l api.TrustLink) bool { return !authorities[l.Certificate] })
}

// compare puts first the private keys in more places, then those that somebody can replace.
func compare(a, b api.TrustGroup) int {
	first := func(f func(api.TrustGroup) bool) int {
		switch x, y := f(a), f(b); {
		case x == y:
			return 0
		case x:
			return -1
		}
		return 1
	}
	return cmp.Or(first(shared), first(private), first(func(g api.TrustGroup) bool { return len(g.Order) > 0 }), cmp.Compare(targets(b), targets(a)),
		strings.Compare(a.Keys[0].Fingerprint, b.Keys[0].Fingerprint))
}
