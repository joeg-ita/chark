package cyclonedx

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

const schema17 = "http://cyclonedx.org/schema/bom-1.7.schema.json"

func write(t *testing.T, cfg map[string]any, format string) []byte {
	t.Helper()
	p, err := Factory(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := p.(plugin.Reporter).Write(context.Background(), testutil.SampleScan(), format, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestJSONValidatesAgainstSchema17(t *testing.T) {
	doc := write(t, nil, FormatJSON)
	testutil.ValidateJSON(t, "testdata/schema", schema17, doc)

	var bom struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				BOMRef string `json:"bom-ref"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			BOMRef   string `json:"bom-ref"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(doc, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.SpecVersion != "1.7" || bom.Metadata.Component.BOMRef != "root" {
		t.Errorf("spec %s, root %q", bom.SpecVersion, bom.Metadata.Component.BOMRef)
	}
	if len(bom.Components) != 3 {
		t.Errorf("components = %d, want 3 (root in metadata)", len(bom.Components))
	}
	if id := bom.Components[0].Licenses[0].License.ID; id != "Apache-2.0" {
		t.Errorf("known license not mapped to SPDX id: %q", id)
	}
	if n := bom.Components[1].Licenses[0].License.Name; n != "Some Custom License" {
		t.Errorf("unknown license = %q", n)
	}
	deps := map[string][]string{}
	for _, d := range bom.Dependencies {
		deps[d.Ref] = d.DependsOn
	}
	if len(deps) != 4 || len(deps["root"]) != 2 || len(deps["c-war"]) != 1 {
		t.Errorf("dependencies = %v (contains+dependsOn on the same pair must collapse)", deps)
	}
}

func TestOlderSpecVersion(t *testing.T) {
	doc := write(t, map[string]any{"spec_version": "1.5"}, FormatJSON)
	if !bytes.Contains(doc, []byte(`"specVersion": "1.5"`)) {
		t.Errorf("not 1.5: %s", doc[:200])
	}
	if _, err := Factory(map[string]any{"spec_version": "2.0"}, nil); err == nil {
		t.Error("spec_version 2.0 accepted")
	}
}

func TestXML(t *testing.T) {
	doc := write(t, nil, FormatXML)
	if !strings.Contains(string(doc), `xmlns="http://cyclonedx.org/schema/bom/1.7"`) || !strings.Contains(string(doc), "log4j-core") {
		t.Errorf("unexpected XML:\n%s", doc)
	}
}

// TestValidateFile validates an external BOM: CHARK_VALIDATE_CDX=path go test -run TestValidateFile
func TestValidateFile(t *testing.T) {
	p := os.Getenv("CHARK_VALIDATE_CDX")
	if p == "" {
		t.Skip("CHARK_VALIDATE_CDX not set")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata/schema", schema17, b)
}

// Who gave the score and the identifiers is not always OSV.
func TestSources(t *testing.T) {
	v := vulnerability(&model.Vulnerability{ID: "CVE-1", Aliases: []string{"GHSA-1", "EUVD-1"}, Severity: "high", SeveritySource: "nvd", CVSS: []model.CVSS{{Version: "3.1", Score: 8, Source: "nvd"}, {Version: "3.0", Score: 7}}})
	rs, refs := *v.Ratings, *v.References
	if rs[0].Source.Name != "NVD" || rs[1].Source.Name != "NVD" || rs[2].Source.Name != "OSV" || refs[0].Source.Name != "OSV" || refs[1].Source.URL != "https://euvd.enisa.europa.eu/vulnerability/EUVD-1" {
		t.Errorf("%+v %+v", rs, refs)
	}
}
