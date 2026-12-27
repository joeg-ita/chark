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
