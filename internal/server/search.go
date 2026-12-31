package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"unicode"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// maxVersions is how many versions are compared for a search.
const maxVersions = 5000

// search is what the searches have in common.
type search struct {
	scope store.Scope
	after []string
	limit int
}

// search reads the page, whose cursor is the key of the last match, and says where to look.
func (s *Server) search(q *request, parts int) (out search, err error) {
	p, err := q.page()
	if err != nil {
		return out, err
	}
	if p.After != "" {
		if json.Unmarshal([]byte(p.After), &out.after) != nil || len(out.after) != parts || slices.ContainsFunc(out.after, func(v string) bool { return strings.Contains(v, "\x00") }) {
			return out, invalid("invalid cursor")
		}
	}
	out.limit = p.Limit
	out.scope.All, out.scope.Projects = authz.Projects(q.principal, authz.ScansRead)
	return out, nil
}

func (s search) next(n int, last func() []string) string {
	if n < s.limit {
		return ""
	}
	b, _ := json.Marshal(last()) // strings
	return base64.RawURLEncoding.EncodeToString(b)
}

// param reads a parameter of a search.
func (q *request) param(name string) (string, error) {
	v := strings.TrimSpace(q.URL.Query().Get(name))
	if len(v) > 300 || strings.ContainsFunc(v, unicode.IsControl) || v != strings.ToValidUTF8(v, "") {
		return "", invalid("invalid %s", name)
	}
	return v, nil
}

func (s *Server) coverage(q *request, in store.Scope) (api.SearchCoverage, error) {
	c, err := s.Store.SearchCoverage(q.Context(), in, jobs.IndexFormat)
	return api.SearchCoverage{Targets: c.Targets, NotIndexed: c.NotIndexed, Unchecked: c.Unchecked, NoCryptography: c.NoCryptography}, err
}

func place(m store.Match) api.SearchPlace {
	return api.SearchPlace{Project: m.Project, ProjectName: m.ProjectName, Target: m.Target, TargetName: m.TargetName, Scan: m.ScanID}
}

func (s *Server) searchComponents(q *request) (any, error) {
	in, err := s.search(q, 5)
	if err != nil {
		return nil, err
	}
	var c store.ComponentQuery
	var wanted string
	for name, to := range map[string]*string{"name": &c.Name, "ecosystem": &c.Ecosystem, "version": &wanted} {
		if *to, err = q.param(name); err != nil {
			return nil, err
		}
	}
	if strings.Trim(c.Name, "*") == "" {
		return nil, invalid("name is required")
	}
	out := api.ComponentMatchList{Items: []api.ComponentMatch{}}
	if wanted != "" {
		constraint, err := versions.ParseConstraint(wanted)
		if err != nil {
			return nil, invalid("%v", err)
		}
		all, err := s.Store.ComponentVersions(q.Context(), in.scope, c, maxVersions+1)
		if err != nil {
			return nil, err
		}
		if len(all) > maxVersions {
			return nil, invalid("too many versions to compare: give a more precise name")
		}
		c.Versions = []store.PackageVersion{}
		for _, v := range all {
			switch ok, err := constraint.Match(v.Ecosystem, v.Version); {
			case err != nil:
				out.NotCompared += v.Count
			case ok:
				c.Versions = append(c.Versions, v)
			}
		}
	}
	ms, err := s.Store.SearchComponents(q.Context(), in.scope, c, in.after, in.limit)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		out.Items = append(out.Items, api.ComponentMatch{SearchPlace: place(m.Match), Ecosystem: m.Ecosystem, Component: m.Component, Version: m.Version, PURL: m.PURL, Development: m.Development})
	}
	out.NextCursor = in.next(len(ms), func() []string { return ms[len(ms)-1].Key() })
	out.Coverage, err = s.coverage(q, in.scope)
	return out, err
}

func (s *Server) searchVulnerabilities(q *request) (any, error) {
	in, err := s.search(q, 6)
	if err != nil {
		return nil, err
	}
	var v store.VulnerabilityQuery
	var severity, exploited string
	for name, to := range map[string]*string{"id": &v.ID, "severity": &severity, "exploited": &exploited} {
		if *to, err = q.param(name); err != nil {
			return nil, err
		}
	}
	if severity != "" {
		i := slices.Index(model.Severities, severity)
		if i < 0 {
			return nil, invalid("severity must be one of: %s", strings.Join(model.Severities, ", "))
		}
		v.Severities = model.Severities[:i+1]
	}
	if exploited != "" && exploited != "true" && exploited != "false" {
		return nil, invalid("exploited must be true or false")
	}
	v.Exploited = exploited == "true"
	if v.ID == "" && severity == "" && !v.Exploited {
		return nil, invalid("id, severity or exploited is required")
	}
	ms, err := s.Store.SearchVulnerabilities(q.Context(), in.scope, v, in.after, in.limit)
	if err != nil {
		return nil, err
	}
	out := api.VulnerabilityMatchList{Items: []api.VulnerabilityMatch{}, NextCursor: in.next(len(ms), func() []string { return ms[len(ms)-1].Key() })}
	for _, m := range ms {
		out.Items = append(out.Items, api.VulnerabilityMatch{SearchPlace: place(m.Match), ID: m.ID, Severity: m.Severity, Exploited: m.Exploited, Ecosystem: m.Ecosystem,
			Component: m.Component, Version: m.Version, Fixed: m.Fixed, Development: m.Development, Assessment: m.Status})
	}
	out.Coverage, err = s.coverage(q, in.scope)
	return out, err
}

var (
	assetTypes     = []string{model.AssetAlgorithm, model.AssetCertificate, model.AssetProtocol, model.AssetMaterial}
	quantumClasses = []string{model.QuantumVulnerable, model.QuantumHybrid, model.QuantumResistant, model.QuantumWeak, model.QuantumUnknown}
)

// fingerprint reads one as openssl writes it, 0A:1B:..., or without the colons.
func fingerprint(v string) (string, error) {
	v = strings.ToLower(strings.ReplaceAll(v, ":", ""))
	if b, err := hex.DecodeString(v); v != "" && (err != nil || len(b) != sha256.Size) {
		return "", invalid("fingerprint must be a SHA-256, 64 hexadecimal digits")
	}
	return v, nil
}

func (s *Server) searchCrypto(q *request) (any, error) {
	in, err := s.search(q, 11)
	if err != nil {
		return nil, err
	}
	var c store.CryptoQuery
	for name, to := range map[string]*string{"name": &c.Name, "type": &c.Type, "quantum": &c.Quantum, "fingerprint": &c.Fingerprint, "library": &c.Library} {
		if *to, err = q.param(name); err != nil {
			return nil, err
		}
	}
	if c.Type != "" && !slices.Contains(assetTypes, c.Type) {
		return nil, invalid("type must be one of: %s", strings.Join(assetTypes, ", "))
	}
	if c.Quantum != "" && !slices.Contains(quantumClasses, c.Quantum) {
		return nil, invalid("quantum must be one of: %s", strings.Join(quantumClasses, ", "))
	}
	if c.Fingerprint, err = fingerprint(c.Fingerprint); err != nil {
		return nil, err
	}
	if strings.Trim(c.Name, "*") == "" && c.Type == "" && c.Quantum == "" && c.Fingerprint == "" && strings.Trim(c.Library, "*") == "" {
		return nil, invalid("name, type, quantum, fingerprint or library is required")
	}
	ms, err := s.Store.SearchCrypto(q.Context(), in.scope, c, in.after, in.limit)
	if err != nil {
		return nil, err
	}
	out := api.CryptoMatchList{Items: []api.CryptoMatch{}, NextCursor: in.next(len(ms), func() []string { return ms[len(ms)-1].Key() })}
	for _, m := range ms {
		out.Items = append(out.Items, api.CryptoMatch{SearchPlace: place(m.Match), Type: m.Type, Name: m.Name, Algorithm: m.Algorithm, Quantum: m.Quantum, Fingerprint: m.Fingerprint,
			Component: m.Component, Version: m.Version, Library: m.Library, LibraryVersion: m.LibraryVersion, Places: m.Places, Linked: m.Linked, Development: m.Development})
	}
	out.Coverage, err = s.coverage(q, in.scope)
	return out, err
}
