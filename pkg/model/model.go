// Package model defines the scan graph: components, crypto assets, vulnerabilities and the
// relationships between them. Every output format (SBOM, CBOM, VEX, reports) is a view of
// this graph, so they stay consistent with each other.
package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"
)

// SchemaVersion is the version of the native chark-json format. Increment it at every
// incompatible change of the structures below.
const SchemaVersion = "1"

// LocationSep separates the levels of a nested location: "app.ear!/lib/x.war!/WEB-INF/lib/y.jar".
const LocationSep = "!/"

// Component types (aligned with CycloneDX).
const (
	TypeApplication = "application"
	TypeLibrary     = "library"
	TypeFramework   = "framework"
	TypeFile        = "file"
	TypeOS          = "operating-system"
	TypeContainer   = "container"
)

// Identification methods, from the strongest to the weakest.
const (
	IDMetadata    = "metadata"    // package metadata (pom.properties, METADATA, buildinfo, lockfile)
	IDManifest    = "manifest"    // a declared manifest without resolution (pom.xml, requirements.txt)
	IDFilename    = "filename"    // file name only
	IDFingerprint = "fingerprint" // content hash
	IDPackage     = "package"     // names of the packages of the code
)

// Relationship types.
const (
	RelContains  = "contains"  // an archive or application contains the component
	RelDependsOn = "dependsOn" // declared dependency
	RelProvides  = "provides"  // a library implements a crypto asset
	RelUses      = "uses"      // a component uses a crypto asset, or an asset uses an algorithm
)

// Scan is the result of a scan.
type Scan struct {
	Schema          string           `json:"schema"`
	Metadata        Metadata         `json:"metadata"`
	Components      []*Component     `json:"components"`
	CryptoAssets    []*CryptoAsset   `json:"cryptoAssets,omitempty"`
	Vulnerabilities []*Vulnerability `json:"vulnerabilities,omitempty"`
	Relationships   []Relationship   `json:"relationships,omitempty"`
	Findings        []Finding        `json:"findings,omitempty"`
	// PQC is nil if the readiness for post-quantum cryptography was not assessed.
	PQC *PQC `json:"pqc,omitempty"`

	mu     sync.Mutex
	index  map[string]*Component   // ID → component, rebuilt lazily
	assets map[string]*CryptoAsset // ID → crypto asset, rebuilt lazily
}

// Metadata describes how and on what the scan ran.
type Metadata struct {
	Target    Target       `json:"target"`
	Tool      Tool         `json:"tool"`
	StartedAt time.Time    `json:"startedAt"`
	Duration  float64      `json:"durationSeconds"`
	Plugins   []PluginInfo `json:"plugins"`
	Stats     Stats        `json:"stats"`
	// Modules are the directories with the manifest of a build tool, such as package.json. The top
	// of the target is not among them.
	Modules  []string  `json:"modules,omitempty"`
	Warnings []Warning `json:"warnings,omitempty"`
	// VulnDB is nil if the vulnerabilities were not looked for.
	VulnDB *VulnDB `json:"vulnDB,omitempty"`
	// RecheckedAt is set if the vulnerabilities were looked for again, later than StartedAt,
	// among the components found then.
	RecheckedAt *time.Time `json:"recheckedAt,omitempty"`
}

// Date is that of what the scan says: when it was made, or last checked again.
func (m Metadata) Date() time.Time {
	if m.RecheckedAt != nil {
		return *m.RecheckedAt
	}
	return m.StartedAt
}

// Target is the scanned object.
type Target struct {
	Input  string `json:"input"`  // as given on the command line
	Source string `json:"source"` // the source plugin that opened it
	Name   string `json:"name"`
	// Root is the ID of the component representing the target itself.
	Root   string            `json:"root"`
	Hashes map[string]string `json:"hashes,omitempty"`
}

// Tool identifies chark.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// PluginInfo is a plugin that took part in the scan.
type PluginInfo struct {
	Name  string   `json:"name"`
	Kinds []string `json:"kinds"`
}

// Stats are counters of the visit.
type Stats struct {
	Files    int   `json:"files"`
	Archives int   `json:"archives"`
	Bytes    int64 `json:"bytes"`
	Skipped  int   `json:"skipped"`
}

// Warning is a non-fatal problem met during the scan.
type Warning struct {
	Plugin   string `json:"plugin,omitempty"`
	Location string `json:"location,omitempty"`
	Message  string `json:"message"`
}

// Component is a software component.
type Component struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Ecosystem  string            `json:"ecosystem,omitempty"` // type of the purl: maven, golang, pypi, npm, nuget, composer, cargo, gem, conan, vcpkg, deb, apk, rpm
	Group      string            `json:"group,omitempty"`
	Name       string            `json:"name"`
	Version    string            `json:"version,omitempty"`
	PURL       string            `json:"purl,omitempty"`
	CPEs       []string          `json:"cpes,omitempty"`
	Licenses   []string          `json:"licenses,omitempty"`
	Hashes     map[string]string `json:"hashes,omitempty"` // algorithm (SHA-1, SHA-256) → hex
	Scope      string            `json:"scope,omitempty"`  // required, optional, excluded (test/dev)
	Locations  []string          `json:"locations"`
	FoundBy    string            `json:"foundBy"`
	Identified Identification    `json:"identification"`
	Properties map[string]string `json:"properties,omitempty"`
}

// Identification says how sure the cataloger is of the identity.
type Identification struct {
	Method     string  `json:"method"`
	Confidence float64 `json:"confidence"` // 0..1
	Evidence   string  `json:"evidence,omitempty"`
}

// Severities, from the highest.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnknown  = "unknown"
)

// Severities in order, from the highest.
var Severities = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown}

// ScopeExcluded is the scope of what is only used for development or tests.
const ScopeExcluded = "excluded"

// PropTest is the property of the components and of the assets that are only in the tests of the
// target, as sample keys and lock files. Such a component has the scope "excluded" too.
const PropTest = "chark:test"

// Vulnerability is a known vulnerability of some components. The advisories about the same
// one are merged: ID is the CVE if there is one, Aliases are the other names.
type Vulnerability struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity"`
	// SeveritySource is set if the severity is not that of an advisory: "nvd".
	SeveritySource string   `json:"severitySource,omitempty"`
	CVSS           []CVSS   `json:"cvss,omitempty"`
	CWEs           []string `json:"cwes,omitempty"` // "CWE-79"
	// Exploited is set if CISA knows that it is exploited (KEV).
	Exploited *Exploited `json:"exploited,omitempty"`
	EPSS      *EPSS      `json:"epss,omitempty"`
	URL       string     `json:"url,omitempty"`
	Published *time.Time `json:"published,omitempty"`
	Modified  *time.Time `json:"modified,omitempty"`
	Affects   []Affected `json:"affects"`
}

// Affected is a component with a vulnerability.
type Affected struct {
	Component string   `json:"component"` // ID
	Fixed     []string `json:"fixed,omitempty"`
	// Advisories that say so.
	Advisories []string `json:"advisories"`
	// Imports is the code with the problem, if an advisory says it.
	Imports []VulnImport `json:"imports,omitempty"`
	// Linked are the functions with the problem found in the binary: it could call them.
	Linked []string `json:"linked,omitempty"`
	// Assessment is nil if nothing more is known than the version.
	Assessment *Assessment `json:"assessment,omitempty"`
}

// VulnImport is a package with a vulnerability.
type VulnImport struct {
	Path string `json:"path"`
	// Symbols are functions, or methods as "Type.Method"; none means the whole package.
	Symbols []string `json:"symbols,omitempty"`
	GOOS    []string `json:"goos,omitempty"` // none means all
	GOARCH  []string `json:"goarch,omitempty"`
}

// Statuses of an assessment, those of VEX.
const (
	StatusNotAffected   = "not_affected"
	StatusAffected      = "affected"
	StatusFixed         = "fixed"
	StatusInvestigating = "under_investigation"
)

// Assessment says whether a component is really affected.
type Assessment struct {
	Status string `json:"status"`
	// Justification of not_affected, as in OpenVEX: vulnerable_code_not_present, ...
	Justification string `json:"justification,omitempty"`
	Statement     string `json:"statement,omitempty"`
	Source        string `json:"source"` // the plugin or the document that says so
}

// Dismissed reports whether the component is known not to be affected.
func (a Affected) Dismissed() bool {
	return a.Assessment != nil && (a.Assessment.Status == StatusNotAffected || a.Assessment.Status == StatusFixed)
}

// Dismissed reports whether no component is really affected.
func (v *Vulnerability) Dismissed() bool {
	return len(v.Affects) > 0 && !slices.ContainsFunc(v.Affects, func(a Affected) bool { return !a.Dismissed() })
}

// Describe says for people what is known besides the version; "" for nothing.
func (a Affected) Describe() string {
	switch {
	case a.Assessment != nil:
		out := strings.ReplaceAll(a.Assessment.Status, "_", " ")
		if j := a.Assessment.Justification; j != "" {
			out += ": " + strings.ReplaceAll(j, "_", " ")
		}
		return out
	case len(a.Linked) > 0:
		return "vulnerable code linked"
	}
	return ""
}

// CVSS is a severity score with its vector.
type CVSS struct {
	Version string  `json:"version"` // 2.0, 3.0, 3.1, 4.0
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	// Source is set if it is not that of an advisory: "nvd".
	Source string `json:"source,omitempty"`
}

// Severity is the rating of the score.
func (c CVSS) Severity() string {
	switch s := c.Score; {
	case s >= 9:
		return SeverityCritical
	case s >= 7:
		return SeverityHigh
	case s >= 4:
		return SeverityMedium
	case s > 0:
		return SeverityLow
	}
	return SeverityUnknown
}

// Exploited says what the CISA KEV catalog knows. The dates are like "2026-12-31".
type Exploited struct {
	Added      string `json:"added"`
	Due        string `json:"due,omitempty"`
	Ransomware bool   `json:"ransomware,omitempty"`
}

// EPSS is the probability of an exploitation in the next 30 days.
type EPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// VulnDB says which data the components were compared with.
type VulnDB struct {
	Feeds []VulnFeed `json:"feeds"`
	// Unchecked are the ecosystems of the target without data, plus "kev" if that is missing.
	Unchecked []string `json:"unchecked,omitempty"`
	// UncheckedComponents is how many components were not compared, because their exact name or
	// version is not known. Those with the scope "excluded" are not counted.
	UncheckedComponents int `json:"uncheckedComponents,omitempty"`
	// NoneChecked is set if there was no component to compare: finding no vulnerabilities says
	// nothing then.
	NoneChecked bool `json:"noneChecked,omitempty"`
	// AsOf is set if the data is not the current one, but that of a date.
	AsOf *time.Time `json:"asOf,omitempty"`
}

// VulnFeed is a source of vulnerabilities.
type VulnFeed struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updatedAt"` // the date of the data, not of its download
}

// Relationship links two nodes of the graph by ID.
type Relationship struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

// Finding is the outcome of an analyzer or a policy.
type Finding struct {
	ID       string `json:"id"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"` // ID of a node
	Message  string `json:"message"`
	Remedy   string `json:"remedy,omitempty"`
}

// Partial is what a plugin returns for one input: the engine merges it into the Scan.
// Relationships may refer to IDs of the Partial or of nodes already in the Scan.
type Partial struct {
	Components    []*Component
	CryptoAssets  []*CryptoAsset
	Relationships []Relationship
	// Files are the locations of what the components installed, with their IDs. What is found
	// there is part of them: see PropInstalledBy.
	Files map[string]string
}

// PropInstalledBy is the property of a component that is part of a package of the operating
// system, with the ID of that. Who made the package may have corrected it without changing its
// version: its vulnerabilities are those of the package.
const PropInstalledBy = "installedBy"

// OfSystem reports whether the component is the operating system or one of its packages.
func (c *Component) OfSystem() bool {
	return c.Type == TypeOS || c.Ecosystem == "deb" || c.Ecosystem == "apk" || c.Ecosystem == "rpm"
}

// AddComponent appends c to the partial, filling its ID if empty, and returns it.
func (p *Partial) AddComponent(c *Component) *Component {
	if c.ID == "" {
		c.ID = ComponentID(c)
	}
	p.Components = append(p.Components, c)
	return c
}

// Relate appends a relationship.
func (p *Partial) Relate(from, to, typ string) {
	p.Relationships = append(p.Relationships, Relationship{From: from, To: to, Type: typ})
}

// ComponentID is a stable ID: the same component in the same place gets the same ID across
// scans, which makes diffs between scans and bom-refs stable.
func ComponentID(c *Component) string {
	key := c.PURL
	if key == "" {
		key = c.Ecosystem + "/" + c.Group + "/" + c.Name + "@" + c.Version
	}
	loc := ""
	if len(c.Locations) > 0 {
		loc = c.Locations[0]
	}
	sum := sha256.Sum256([]byte(key + "|" + loc + "|" + c.FoundBy))
	return "c-" + hex.EncodeToString(sum[:8])
}

// New creates an empty scan.
func New() *Scan {
	return &Scan{Schema: SchemaVersion, Components: []*Component{}}
}

// Merge adds the content of a partial; components with an ID already present are merged
// (locations united) instead of duplicated. Safe for concurrent use.
func (s *Scan) Merge(p *Partial) {
	if p == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range p.Components {
		if prev := s.componentLocked(c.ID); prev != nil {
			for _, l := range c.Locations {
				if !slices.Contains(prev.Locations, l) {
					prev.Locations = append(prev.Locations, l)
				}
			}
			continue
		}
		s.Components = append(s.Components, c)
		if s.index != nil {
			s.index[c.ID] = c
		}
	}
	for _, a := range p.CryptoAssets {
		s.mergeAsset(a)
	}
	s.Relationships = append(s.Relationships, p.Relationships...)
}

// Replace takes the content of another scan, which must not be used afterwards.
func (s *Scan) Replace(o *Scan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Schema, s.Metadata, s.Components, s.CryptoAssets, s.Relationships = o.Schema, o.Metadata, o.Components, o.CryptoAssets, o.Relationships
	s.Vulnerabilities, s.Findings, s.PQC = o.Vulnerabilities, o.Findings, o.PQC
	s.index, s.assets = nil, nil
}

// Warn records a non-fatal problem. Safe for concurrent use.
func (s *Scan) Warn(plugin, location, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Metadata.Warnings = append(s.Metadata.Warnings, Warning{Plugin: plugin, Location: location, Message: msg})
}

// Component returns a component by ID.
func (s *Scan) Component(id string) *Component {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.componentLocked(id)
}

func (s *Scan) componentLocked(id string) *Component {
	if len(s.index) != len(s.Components) {
		s.index = make(map[string]*Component, len(s.Components))
		for _, c := range s.Components {
			s.index[c.ID] = c
		}
	}
	return s.index[id]
}

// Normalize sorts the graph and removes duplicate relationships, so that the same input
// always produces the same output.
func (s *Scan) Normalize() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.Components { // the first one is part of the order
		slices.Sort(c.Locations)
	}
	slices.SortStableFunc(s.Components, func(a, b *Component) int {
		if c := strings.Compare(firstLocation(a), firstLocation(b)); c != 0 {
			return c
		}
		if c := strings.Compare(a.PURL, b.PURL); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	s.normalizeAssets()
	seen := map[Relationship]bool{}
	rels := s.Relationships[:0]
	for _, r := range s.Relationships {
		if r.From == r.To || seen[r] {
			continue
		}
		seen[r] = true
		rels = append(rels, r)
	}
	slices.SortFunc(rels, func(a, b Relationship) int {
		return strings.Compare(a.From+a.Type+a.To, b.From+b.Type+b.To)
	})
	s.Relationships = rels
	slices.SortFunc(s.Vulnerabilities, func(a, b *Vulnerability) int {
		return cmp.Or(cmp.Compare(slices.Index(Severities, a.Severity), slices.Index(Severities, b.Severity)), strings.Compare(a.ID, b.ID))
	})
	slices.SortFunc(s.Metadata.Warnings, func(a, b Warning) int {
		return strings.Compare(a.Location+a.Plugin+a.Message, b.Location+b.Plugin+b.Message)
	})
}

func firstLocation(c *Component) string {
	if len(c.Locations) == 0 {
		return ""
	}
	return c.Locations[0]
}

// ParentLocation returns the location of the archive that contains loc, or "" at top level.
// "a.ear!/lib/b.jar" → "a.ear"; "a.ear!/lib/b.jar!/META-INF/x" → "a.ear!/lib/b.jar".
func ParentLocation(loc string) string {
	i := strings.LastIndex(loc, LocationSep)
	if i < 0 {
		return ""
	}
	return loc[:i]
}
