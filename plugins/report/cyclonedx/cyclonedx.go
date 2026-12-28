// Package cyclonedx writes the scan as a CycloneDX 1.7 BOM (JSON or XML): everything that was
// found, or only the cryptography (CBOM).
package cyclonedx

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"reflect"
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
	// The CBOM: the crypto assets, with the components that use or provide them.
	FormatCBOMJSON = "cbom-json"
	FormatCBOMXML  = "cbom-xml"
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

func (*reporter) Name() string  { return Name }
func (*reporter) Offline() bool { return true }
func (*reporter) Formats() []string {
	return []string{FormatJSON, FormatXML, FormatCBOMJSON, FormatCBOMXML}
}

func (r *reporter) Write(_ context.Context, s *model.Scan, format string, w io.Writer) error {
	cbom := format == FormatCBOMJSON || format == FormatCBOMXML
	if r.version < cdx.SpecVersion1_6 { // the first with cryptography
		if cbom {
			return fmt.Errorf("a CBOM needs spec_version 1.6 or later, not %s", r.version)
		}
		s = withoutCrypto(s)
	}
	if cbom {
		s = onlyCrypto(s)
	}
	bom := Convert(s)
	f := cdx.BOMFileFormatJSON
	if format == FormatXML || format == FormatCBOMXML {
		f = cdx.BOMFileFormatXML
	}
	enc := cdx.NewBOMEncoder(w, f)
	enc.SetPretty(true)
	// The conversion of cyclonedx-go 0.12 turns the crypto assets into applications, and drops
	// the zeros behind pointers, such as the quantum level of RSA: it is only for the versions
	// without cryptography.
	switch r.version {
	case cdx.SpecVersion1_6:
		downgrade(bom)
		fallthrough
	case cdx.SpecVersion1_7:
		return enc.Encode(bom)
	}
	return enc.EncodeVersion(bom, r.version)
}

// Convert builds the CycloneDX BOM of a scan. The root component becomes metadata.component,
// "contains", "dependsOn", "uses" and "provides" relationships become the dependency graph.
func Convert(s *model.Scan) *cdx.BOM {
	bom := cdx.NewBOM()
	bom.SerialNumber = "urn:uuid:" + uuid()
	tool := cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    s.Metadata.Tool.Name,
		Version: s.Metadata.Tool.Version,
	}
	bom.Metadata = &cdx.Metadata{
		Timestamp: s.Metadata.Date().UTC().Format(time.RFC3339),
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
	assessed := map[string]*model.PQCAsset{}
	if s.PQC != nil {
		for i := range s.PQC.Assets {
			assessed[s.PQC.Assets[i].Asset] = &s.PQC.Assets[i]
		}
	}
	for _, a := range s.CryptoAssets {
		comps = append(comps, asset(a, assessed[a.ID]))
	}
	bom.Components = &comps

	deps, provides := map[string][]string{}, map[string][]string{}
	for _, r := range s.Relationships { // no duplicates of the same type
		if r.Type == model.RelProvides {
			provides[r.From] = append(provides[r.From], r.To)
		} else {
			deps[r.From] = append(deps[r.From], r.To)
		}
	}
	var graph []cdx.Dependency
	node := func(id string) { // every component, also the leaves, as the spec recommends
		d := cdx.Dependency{Ref: id}
		if to := deps[id]; len(to) > 0 {
			slices.Sort(to)
			to = slices.Compact(to)
			d.Dependencies = &to
		}
		if to := provides[id]; len(to) > 0 {
			slices.Sort(to)
			to = slices.Compact(to)
			d.Provides = &to
		}
		graph = append(graph, d)
	}
	for _, c := range s.Components {
		node(c.ID)
	}
	for _, a := range s.CryptoAssets {
		node(a.ID)
	}
	bom.Dependencies = &graph
	if s.Metadata.VulnDB != nil { // an empty list says that they were looked for
		vulns := []cdx.Vulnerability{}
		for _, v := range s.Vulnerabilities {
			vulns = append(vulns, analyzed(v)...)
		}
		bom.Vulnerabilities = &vulns
	}
	return bom
}

var methods = map[string]cdx.ScoringMethod{"2.0": cdx.ScoringMethodCVSSv2, "3.0": cdx.ScoringMethodCVSSv3, "3.1": cdx.ScoringMethodCVSSv31, "4.0": cdx.ScoringMethodCVSSv4}

// analyzed writes a vulnerability once for each thing that is known about its components:
// CycloneDX has one analysis for all of them.
func analyzed(v *model.Vulnerability) []cdx.Vulnerability {
	states := map[string]cdx.ImpactAnalysisState{model.StatusNotAffected: cdx.IASNotAffected, model.StatusAffected: cdx.IASExploitable,
		model.StatusFixed: cdx.IASResolved, model.StatusInvestigating: cdx.IASInTriage}
	// The others have no equivalent: the detail has them.
	reasons := map[string]cdx.ImpactAnalysisJustification{"vulnerable_code_not_present": cdx.IAJCodeNotPresent, "component_not_present": cdx.IAJCodeNotPresent,
		"vulnerable_code_not_in_execute_path": cdx.IAJCodeNotReachable, "inline_mitigations_already_exist": cdx.IAJProtectedByMitigatingControl}
	var out []cdx.Vulnerability
	index := map[string]int{}
	for _, a := range v.Affects {
		key := ""
		var an *cdx.VulnerabilityAnalysis
		if x := a.Assessment; x != nil {
			an = &cdx.VulnerabilityAnalysis{State: states[x.Status], Detail: strings.TrimSpace(a.Describe() + " (" + x.Source + "). " + x.Statement)}
			if x.Status == model.StatusNotAffected {
				an.Justification = reasons[x.Justification]
			}
			key = string(an.State) + an.Detail
		} else if len(a.Linked) > 0 {
			an = &cdx.VulnerabilityAnalysis{State: cdx.IASInTriage, Detail: "Vulnerable functions in the binary: " + strings.Join(a.Linked, ", ")}
			key = an.Detail
		}
		if _, ok := index[key]; !ok {
			part := *v
			part.Affects = nil
			for _, b := range v.Affects {
				if reflect.DeepEqual(a.Assessment, b.Assessment) && slices.Equal(a.Linked, b.Linked) {
					part.Affects = append(part.Affects, b)
				}
			}
			index[key] = len(out)
			x := vulnerability(&part)
			x.Analysis = an
			if len(out) > 0 {
				x.BOMRef += "-" + strconv.Itoa(len(out)+1)
			}
			out = append(out, x)
		}
	}
	return out
}

func vulnerability(v *model.Vulnerability) cdx.Vulnerability {
	osv := &cdx.Source{Name: "OSV", URL: v.URL}
	if strings.HasPrefix(v.URL, "https://nvd.nist.gov/") { // the libraries of C and C++
		osv.Name = "NVD"
	}
	out := cdx.Vulnerability{BOMRef: "vuln-" + v.ID, ID: v.ID, Source: osv, Description: v.Summary}
	var refs []cdx.VulnerabilityReference
	for _, a := range v.Aliases {
		source := &cdx.Source{Name: "OSV", URL: "https://osv.dev/vulnerability/" + a}
		if strings.HasPrefix(a, "EUVD-") {
			source = &cdx.Source{Name: "EUVD", URL: "https://euvd.enisa.europa.eu/vulnerability/" + a}
		}
		refs = append(refs, cdx.VulnerabilityReference{ID: a, Source: source})
	}
	if refs != nil {
		out.References = &refs
	}
	// The overall severity first: it is the one of the other reports.
	nvd := &cdx.Source{Name: "NVD", URL: "https://nvd.nist.gov/vuln/detail/" + v.ID}
	by := func(source string) *cdx.Source {
		if source == "nvd" {
			return nvd
		}
		return osv
	}
	ratings := []cdx.VulnerabilityRating{{Source: by(v.SeveritySource), Severity: cdx.Severity(v.Severity), Method: cdx.ScoringMethodOther}}
	for _, c := range v.CVSS {
		ratings = append(ratings, cdx.VulnerabilityRating{Source: by(c.Source), Score: &c.Score, Severity: cdx.Severity(c.Severity()), Method: methods[c.Version], Vector: c.Vector})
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
	case model.TypeContainer:
		return cdx.ComponentTypeContainer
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
