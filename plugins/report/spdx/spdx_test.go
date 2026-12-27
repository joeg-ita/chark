package spdx

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/plugin"
)

const schema23 = "http://spdx.org/rdf/terms/2.3"

func TestValidatesAgainstSchema23(t *testing.T) {
	p, _ := Factory(nil, nil)
	var buf bytes.Buffer
	if err := p.(plugin.Reporter).Write(context.Background(), testutil.SampleScan(), FormatJSON, &buf); err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata", schema23, buf.Bytes())

	var doc document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Packages) != 4 || doc.DocumentDescribes[0] != "SPDXRef-root" {
		t.Errorf("packages %d, describes %v", len(doc.Packages), doc.DocumentDescribes)
	}
	lic := map[string]string{}
	for _, p := range doc.Packages {
		lic[p.Name] = p.LicenseDeclared
	}
	if lic["com.example:web"] != "Apache-2.0" || lic["org.apache.logging.log4j:log4j-core"] != "NOASSERTION" {
		t.Errorf("licenses = %v", lic)
	}
	rels := map[string]int{}
	for _, r := range doc.Relationships {
		rels[r.RelationshipType]++
	}
	if rels["DESCRIBES"] != 1 || rels["CONTAINS"] != 3 || rels["DEPENDS_ON"] != 1 {
		t.Errorf("relationships = %v", rels)
	}
}

// TestValidateFile validates an external document: CHARK_VALIDATE_SPDX=path go test -run TestValidateFile
func TestValidateFile(t *testing.T) {
	p := os.Getenv("CHARK_VALIDATE_SPDX")
	if p == "" {
		t.Skip("CHARK_VALIDATE_SPDX not set")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata", schema23, b)
}

func TestReporterAndUnknownOption(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := p.(plugin.Reporter); r.Name() != Name || !plugin.IsOffline(p) || len(r.Formats()) != 1 || r.Formats()[0] != FormatJSON {
		t.Errorf("name %q, formats %v", r.Name(), r.Formats())
	}
	if _, err := Factory(map[string]any{"nope": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
