// Package testutil holds helpers shared by the tests.
package testutil

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/joeg-ita/chark/pkg/model"
)

// ValidateJSON validates doc against the schema with the given $id, after loading every
// *.json in dir as a resource under its own $id.
func ValidateJSON(t *testing.T, dir, id string, doc []byte) {
	t.Helper()
	c := jsonschema.NewCompiler()
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no schemas in %s", dir)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		sid, _ := v.(map[string]any)["$id"].(string)
		if sid == "" { // before draft 6
			sid, _ = v.(map[string]any)["id"].(string)
		}
		if sid == "" {
			t.Fatalf("%s: no $id", f)
		}
		if err := c.AddResource(sid, v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	sch, err := c.Compile(id)
	if err != nil {
		t.Fatalf("compiling %s: %v", id, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatalf("document is not JSON: %v", err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("document does not validate against %s:\n%v", id, err)
	}
}

// SampleScan returns a scan exercising the fields the reporters convert.
func SampleScan() *model.Scan {
	s := model.New()
	s.Metadata = model.Metadata{
		Target:    model.Target{Input: "app.ear", Source: "file", Name: "app.ear", Root: "root", Hashes: map[string]string{"SHA-256": "ab"}},
		Tool:      model.Tool{Name: "chark", Version: "test"},
		StartedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
	}
	root := &model.Component{ID: "root", Type: model.TypeApplication, Name: "app.ear", Locations: []string{"."}, FoundBy: "chark",
		Identified: model.Identification{Method: model.IDFilename, Confidence: 1}}
	war := &model.Component{ID: "c-war", Type: model.TypeApplication, Ecosystem: "maven", Group: "com.example", Name: "web", Version: "1.0",
		PURL: "pkg:maven/com.example/web@1.0", Locations: []string{"app.ear!/web.war"}, FoundBy: "java",
		Hashes:     map[string]string{"SHA-1": "da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		Licenses:   []string{"Apache License, Version 2.0"},
		Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.95, Evidence: "META-INF/maven/com.example/web/pom.properties"}}
	lib := &model.Component{ID: "c-lib", Type: model.TypeLibrary, Ecosystem: "maven", Group: "org.apache.logging.log4j", Name: "log4j-core", Version: "2.14.1",
		PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Scope: "required", Licenses: []string{"Some Custom License"},
		Locations: []string{"app.ear!/web.war!/WEB-INF/lib/log4j-core-2.14.1.jar"}, FoundBy: "java",
		Properties: map[string]string{"chark:embedded": "shaded"},
		Identified: model.Identification{Method: model.IDFilename, Confidence: 0.4}}
	noPurl := &model.Component{ID: "c-nopurl", Type: model.TypeLibrary, Name: "mystery", Scope: "excluded",
		Locations: []string{"app.ear!/lib/mystery.jar"}, FoundBy: "java", Identified: model.Identification{Method: model.IDFilename, Confidence: 0.4}}
	s.Components = []*model.Component{root, war, lib, noPurl}
	s.Relationships = []model.Relationship{
		{From: "root", To: "c-war", Type: model.RelContains},
		{From: "root", To: "c-nopurl", Type: model.RelContains},
		{From: "c-war", To: "c-lib", Type: model.RelContains},
		{From: "c-war", To: "c-lib", Type: model.RelDependsOn},
	}
	return s
}

// AddVulnerabilities adds to SampleScan what a scan finds with a vulnerability database.
func AddVulnerabilities(s *model.Scan) *model.Scan {
	at := time.Date(2021, 12, 10, 0, 40, 56, 0, time.UTC)
	s.Metadata.VulnDB = &model.VulnDB{Feeds: []model.VulnFeed{{Name: "maven", UpdatedAt: at}}, Unchecked: []string{"npm"}}
	s.Warn("vulndb", "", "no vulnerability data for the ecosystem npm")
	s.Vulnerabilities = []*model.Vulnerability{
		{ID: "CVE-2021-44228", Aliases: []string{"GHSA-jfh8-c2jp-5v3q"}, Summary: "Remote code injection in Log4j", Severity: model.SeverityCritical,
			CVSS: []model.CVSS{{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", Score: 10}}, CWEs: []string{"CWE-20", "CWE-917"},
			Exploited: &model.Exploited{Added: "2021-12-10", Due: "2021-12-24", Ransomware: true}, EPSS: &model.EPSS{Score: 0.945, Percentile: 0.999},
			URL: "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q", Published: &at, Modified: &at,
			Affects: []model.Affected{{Component: "c-lib", Fixed: []string{"2.15.0"}, Advisories: []string{"GHSA-jfh8-c2jp-5v3q"}}}},
		{ID: "OSV-2026-1", Severity: model.SeverityUnknown, URL: "https://osv.dev/vulnerability/OSV-2026-1",
			Affects: []model.Affected{{Component: "c-nopurl", Advisories: []string{"OSV-2026-1"}}, {Component: "c-war", Advisories: []string{"OSV-2026-1"}}}},
	}
	return s
}

// AddCrypto adds to SampleScan the crypto assets of every type.
func AddCrypto(s *model.Scan) *model.Scan {
	level := func(n int) *int { return &n }
	at := func(symbol string, line int, context string) []model.Evidence {
		return []model.Evidence{{Location: "app.ear!/web.war!/WEB-INF/classes/A.class", Symbol: symbol, Line: line, Context: context, FoundBy: "test"}}
	}
	s.CryptoAssets = []*model.CryptoAsset{
		{ID: "k-gcm", AssetType: model.AssetAlgorithm, Name: "AES-256-GCM", OID: "2.16.840.1.101.3.4.1.46", Evidence: at("com.acme.A.run", 7, "Cipher AES/GCM/NoPadding"),
			Algorithm: &model.Algorithm{Primitive: "ae", Family: "AES", Parameter: "256", Mode: "gcm", ClassicalLevel: level(256), QuantumLevel: level(5)}},
		{ID: "k-kw", AssetType: model.AssetAlgorithm, Name: "SM4-XTS-ISO10126", Evidence: at("com.acme.A.run", 8, ""),
			Algorithm: &model.Algorithm{Primitive: "block-cipher", Family: "SM4", Mode: "xts", Padding: "iso10126"}},
		{ID: "k-ec", AssetType: model.AssetAlgorithm, Name: "EC-P-256", Algorithm: &model.Algorithm{Primitive: "other", Family: "EC", Curve: "nist/P-256", ClassicalLevel: level(128), QuantumLevel: level(0)}},
		{ID: "k-sig", AssetType: model.AssetAlgorithm, Name: "ECDSA-SHA-256", Algorithm: &model.Algorithm{Primitive: "signature", Family: "ECDSA", Hash: "SHA-256", QuantumLevel: level(0)}},
		{ID: "k-md5", AssetType: model.AssetAlgorithm, Name: "MD5", Algorithm: &model.Algorithm{Primitive: "hash", Family: "MD5", ClassicalLevel: level(0), QuantumLevel: level(0)}},
		{ID: "k-unknown", AssetType: model.AssetAlgorithm, Name: "Mac chosen at run time", Evidence: at("com.acme.A.mac", 9, ""), Properties: map[string]string{"chark:crypto:unresolved": "true"},
			Algorithm: &model.Algorithm{Primitive: "unknown"}},
		{ID: "k-cert", AssetType: model.AssetCertificate, Name: "example.org", Evidence: at("", 1, ""),
			Certificate: &model.Certificate{Subject: "CN=example.org", Issuer: "CN=ca", Serial: "0a", SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Signature: "k-sig", PublicKey: "k-ec"}},
		{ID: "k-key", AssetType: model.AssetMaterial, Name: "EC-P-256 private key", Evidence: at("server", 0, "opened with the default password"),
			Material: &model.Material{Type: model.MaterialPrivateKey, Algorithm: "k-ec", Size: 256, Format: "PKCS#12", Encrypted: true, Fingerprint: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}},
		{ID: "k-tls", AssetType: model.AssetProtocol, Name: "TLS 1.3", Evidence: at("com.acme.A.tls", 12, "SSLContext TLSv1.3"),
			Protocol: &model.Protocol{Type: "tls", Version: "1.3", CipherSuites: []model.CipherSuite{{Name: "TLS_AES_256_GCM_SHA384", Algorithms: []string{"k-gcm"}}, {Name: "OTHER"}}}},
	}
	for _, r := range [][2]string{{"c-war", "k-gcm"}, {"c-war", "k-kw"}, {"c-war", "k-unknown"}, {"c-war", "k-cert"}, {"c-war", "k-key"}, {"c-war", "k-tls"}, {"k-cert", "k-sig"}, {"k-cert", "k-ec"}, {"k-key", "k-ec"}} {
		s.Relationships = append(s.Relationships, model.Relationship{From: r[0], To: r[1], Type: model.RelUses})
	}
	s.Relationships = append(s.Relationships, model.Relationship{From: "c-lib", To: "k-md5", Type: model.RelProvides})
	return s
}
