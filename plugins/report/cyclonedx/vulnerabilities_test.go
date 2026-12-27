package cyclonedx

import (
	"bytes"
	"context"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestVulnerabilities(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Vulnerabilities[0].CVSS = append(s.Vulnerabilities[0].CVSS, model.CVSS{Version: "4.0", Vector: "CVSS:4.0/AV:N", Score: 9.9})
	for _, version := range []string{"1.4", "1.7"} {
		p, err := Factory(map[string]any{"spec_version": version}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := p.(plugin.Reporter).Write(context.Background(), s, FormatJSON, &buf); err != nil {
			t.Fatal(err)
		}
		if version == "1.7" {
			testutil.ValidateJSON(t, "testdata/schema", schema17, buf.Bytes())
		}
		var bom cdx.BOM
		if err := cdx.NewBOMDecoder(&buf, cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
			t.Fatal(err)
		}
		if bom.Vulnerabilities == nil || len(*bom.Vulnerabilities) != 2 {
			t.Fatalf("%s: %+v", version, bom.Vulnerabilities)
		}
		v := (*bom.Vulnerabilities)[0]
		if v.ID != "CVE-2021-44228" || len(*v.Ratings) != 3 || (*v.Ratings)[0].Severity != cdx.SeverityCritical || *(*v.Ratings)[1].Score != 10 || len(*v.CWEs) != 2 ||
			v.Recommendation != "Fixed in 2.15.0" || (*v.Affects)[0].Ref != "c-lib" || (*v.References)[0].ID != "GHSA-jfh8-c2jp-5v3q" || len(*v.Properties) != 4 {
			t.Errorf("%s: %+v", version, v)
		}
	}
	s.Vulnerabilities[1].Affects[0].Assessment = &model.Assessment{Status: "not_affected", Justification: "vulnerable_code_not_present", Statement: "Not there.", Source: "go-reachability"}
	s.Vulnerabilities[1].Affects[1].Linked = []string{"a.F"}
	vs := *Convert(s).Vulnerabilities
	if len(vs) != 3 || vs[0].Analysis != nil || vs[1].Analysis.State != "not_affected" || vs[1].Analysis.Justification != "code_not_present" || len(*vs[1].Affects) != 1 ||
		vs[2].Analysis.State != "in_triage" || vs[2].BOMRef == vs[1].BOMRef {
		t.Errorf("%+v", vs)
	}
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := p.(plugin.Reporter).Write(context.Background(), s, FormatJSON, &buf); err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata/schema", schema17, buf.Bytes())
	if Convert(testutil.SampleScan()).Vulnerabilities != nil {
		t.Error("vulnerabilities in a BOM that did not look for them")
	}
}

// The libraries of C and C++ are compared with the NVD, which is then the source.
func TestVulnerabilityOfTheNVD(t *testing.T) {
	v := vulnerability(&model.Vulnerability{ID: "CVE-1", Severity: "high", SeveritySource: "nvd", URL: "https://nvd.nist.gov/vuln/detail/CVE-1"})
	if v.Source.Name != "NVD" || v.Source.URL != "https://nvd.nist.gov/vuln/detail/CVE-1" {
		t.Errorf("source: %+v", v.Source)
	}
}
