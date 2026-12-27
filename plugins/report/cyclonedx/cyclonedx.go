// Package cyclonedx writes the scan as a CycloneDX 1.7 BOM (JSON or XML).
package cyclonedx

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/joeg-ita/chark/internal/license"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "cyclonedx"

// Formats handled.
const (
	FormatJSON = "cyclonedx-json"
	FormatXML  = "cyclonedx-xml"
)

// Config of the plugin.
type Config struct {
	// SpecVersion is the CycloneDX version written: 1.4, 1.5, 1.6 or 1.7 (default).
	SpecVersion string `yaml:"spec_version"`
}

// Factory creates the reporter.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	c := Config{SpecVersion: "1.7"}
	if err := plugin.DecodeConfig(cfg, &c); err != nil {
		return nil, err
	}
	v, ok := versions[c.SpecVersion]
	if !ok {
		return nil, fmt.Errorf("spec_version %q not supported (1.4, 1.5, 1.6, 1.7)", c.SpecVersion)
	}
	return &reporter{version: v}, nil
}

var versions = map[string]cdx.SpecVersion{
	"1.4": cdx.SpecVersion1_4, "1.5": cdx.SpecVersion1_5, "1.6": cdx.SpecVersion1_6, "1.7": cdx.SpecVersion1_7,
}

type reporter struct{ version cdx.SpecVersion }

func (*reporter) Name() string      { return Name }
func (*reporter) Offline() bool     { return true }
func (*reporter) Formats() []string { return []string{FormatJSON, FormatXML} }

func (r *reporter) Write(_ context.Context, s *model.Scan, format string, w io.Writer) error {
	bom := Convert(s)
	f := cdx.BOMFileFormatJSON
	if format == FormatXML {
		f = cdx.BOMFileFormatXML
	}
	enc := cdx.NewBOMEncoder(w, f)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, r.version)
}

// Convert builds the CycloneDX BOM of a scan. The root component becomes metadata.component,
// "contains" and "dependsOn" relationships become the dependency graph.
func Convert(s *model.Scan) *cdx.BOM {
	bom := cdx.NewBOM()
	bom.SerialNumber = "urn:uuid:" + uuid()
	tool := cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    s.Metadata.Tool.Name,
		Version: s.Metadata.Tool.Version,
	}
	bom.Metadata = &cdx.Metadata{
		Timestamp: s.Metadata.StartedAt.UTC().Format(time.RFC3339),
		Tools:     &cdx.ToolsChoice{Components: &[]cdx.Component{tool}},
	}
	var comps []cdx.Component
	for _, c := range s.Components {
		cc := component(c)
		if c.ID == s.Metadata.Target.Root {
			bom.Metadata.Component = &cc
			continue
		}
		comps = append(comps, cc)
	}
	bom.Components = &comps

	deps := map[string][]string{}
	for _, r := range s.Relationships {
		if r.Type == model.RelContains || r.Type == model.RelDependsOn {
			if !slices.Contains(deps[r.From], r.To) {
				deps[r.From] = append(deps[r.From], r.To)
			}
		}
	}
	var graph []cdx.Dependency
	for _, c := range s.Components { // every component, also the leaves, as the spec recommends
		d := cdx.Dependency{Ref: c.ID}
		if to := deps[c.ID]; len(to) > 0 {
			slices.Sort(to)
			d.Dependencies = &to
		}
		graph = append(graph, d)
	}
	bom.Dependencies = &graph
	if s.Metadata.VulnDB != nil { // an empty list says that they were looked for
		vulns := []cdx.Vulnerability{}
		for _, v := range s.Vulnerabilities {
			vulns = append(vulns, vulnerability(v))
		}
		bom.Vulnerabilities = &vulns
	}
	return bom
}

var methods = map[string]cdx.ScoringMethod{"2.0": cdx.ScoringMethodCVSSv2, "3.0": cdx.ScoringMethodCVSSv3, "3.1": cdx.ScoringMethodCVSSv31, "4.0": cdx.ScoringMethodCVSSv4}

func vulnerability(v *model.Vulnerability) cdx.Vulnerability {
	osv := &cdx.Source{Name: "OSV", URL: v.URL}
	out := cdx.Vulnerability{BOMRef: "vuln-" + v.ID, ID: v.ID, Source: osv, Description: v.Summary}
	var refs []cdx.VulnerabilityReference
	for _, a := range v.Aliases {
		refs = append(refs, cdx.VulnerabilityReference{ID: a, Source: &cdx.Source{Name: "OSV", URL: "https://osv.dev/vulnerability/" + a}})
	}
	if refs != nil {
		out.References = &refs
	}
	// The overall severity first: it is the one of the other reports.
	ratings := []cdx.VulnerabilityRating{{Source: osv, Severity: cdx.Severity(v.Severity), Method: cdx.ScoringMethodOther}}
	for _, c := range v.CVSS {
		ratings = append(ratings, cdx.VulnerabilityRating{Source: osv, Score: &c.Score, Severity: cdx.Severity(c.Severity()), Method: methods[c.Version], Vector: c.Vector})
	}
	out.Ratings = &ratings
	var cwes []int
	for _, c := range v.CWEs {
		if n, err := strconv.Atoi(strings.TrimPrefix(c, "CWE-")); err == nil {
			cwes = append(cwes, n)
		}
	}
	if cwes != nil {
		out.CWEs = &cwes
	}
	if v.Published != nil {
		out.Published = v.Published.UTC().Format(time.RFC3339)
	}
	if v.Modified != nil {
		out.Updated = v.Modified.UTC().Format(time.RFC3339)
	}
	var affects []cdx.Affects
	var fixed []string
	for _, a := range v.Affects {
		affects = append(affects, cdx.Affects{Ref: a.Component})
		for _, f := range a.Fixed {
			if !slices.Contains(fixed, f) {
				fixed = append(fixed, f)
			}
		}
	}
	out.Affects = &affects
	if fixed != nil {
		out.Recommendation = "Fixed in " + strings.Join(fixed, ", ")
	}
	var props []cdx.Property
	if e := v.Exploited; e != nil {
		props = append(props, cdx.Property{Name: "chark:kev:added", Value: e.Added}, cdx.Property{Name: "chark:kev:ransomware", Value: strconv.FormatBool(e.Ransomware)})
	}
	if e := v.EPSS; e != nil {
		props = append(props, cdx.Property{Name: "chark:epss:score", Value: strconv.FormatFloat(e.Score, 'f', -1, 64)},
			cdx.Property{Name: "chark:epss:percentile", Value: strconv.FormatFloat(e.Percentile, 'f', -1, 64)})
	}
	if props != nil {
		out.Properties = &props
	}
	return out
}

func component(c *model.Component) cdx.Component {
	out := cdx.Component{
		BOMRef:     c.ID,
		Type:       componentType(c.Type),
		Group:      c.Group,
		Name:       c.Name,
		Version:    c.Version,
		PackageURL: c.PURL,
		Scope:      cdx.Scope(c.Scope),
	}
	if len(c.CPEs) > 0 {
		out.CPE = c.CPEs[0]
	}
	if len(c.Hashes) > 0 {
		var hs []cdx.Hash
		for _, alg := range sortedKeys(c.Hashes) {
			hs = append(hs, cdx.Hash{Algorithm: cdx.HashAlgorithm(alg), Value: c.Hashes[alg]})
		}
		out.Hashes = &hs
	}
	if len(c.Licenses) > 0 {
		var ls cdx.Licenses
		for _, l := range c.Licenses {
			if id, ok := license.SPDX(l); ok {
				ls = append(ls, cdx.LicenseChoice{License: &cdx.License{ID: id}})
			} else {
				ls = append(ls, cdx.LicenseChoice{License: &cdx.License{Name: l}})
			}
		}
		out.Licenses = &ls
	}

	props := []cdx.Property{{Name: "chark:foundBy", Value: c.FoundBy}}
	if c.Ecosystem != "" {
		props = append(props, cdx.Property{Name: "chark:ecosystem", Value: c.Ecosystem})
	}
	for _, k := range sortedKeys(c.Properties) {
		props = append(props, cdx.Property{Name: k, Value: c.Properties[k]})
	}
	out.Properties = &props

	var occ []cdx.EvidenceOccurrence
	for _, l := range c.Locations {
		occ = append(occ, cdx.EvidenceOccurrence{Location: l})
	}
	conf := float32(c.Identified.Confidence)
	field := cdx.EvidenceIdentityFieldTypePURL
	if c.PURL == "" {
		field = cdx.EvidenceIdentityFieldTypeName
	}
	method := cdx.EvidenceIdentityMethod{Technique: technique(c.Identified.Method), Confidence: &conf, Value: c.Identified.Evidence}
	out.Evidence = &cdx.Evidence{
		Identity: &cdx.EvidenceIdentityChoice{Identities: &[]cdx.EvidenceIdentity{{
			Field: field, Confidence: &conf, Methods: &[]cdx.EvidenceIdentityMethod{method},
		}}},
	}
	if len(occ) > 0 {
		out.Evidence.Occurrences = &occ
	}
	return out
}

func componentType(t string) cdx.ComponentType {
	switch t {
	case model.TypeApplication:
		return cdx.ComponentTypeApplication
	case model.TypeFramework:
		return cdx.ComponentTypeFramework
	case model.TypeFile:
		return cdx.ComponentTypeFile
	case model.TypeOS:
		return cdx.ComponentTypeOS
	}
	return cdx.ComponentTypeLibrary
}

func technique(method string) cdx.EvidenceIdentityTechnique {
	switch method {
	case model.IDMetadata, model.IDManifest:
		return cdx.EvidenceIdentityTechniqueManifestAnalysis
	case model.IDFilename:
		return cdx.EvidenceIdentityTechniqueFilename
	case model.IDFingerprint:
		return cdx.EvidenceIdentityTechniqueHashComparison
	}
	return cdx.EvidenceIdentityTechniqueOther
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// uuid returns a random RFC 4122 version 4 UUID.
func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
