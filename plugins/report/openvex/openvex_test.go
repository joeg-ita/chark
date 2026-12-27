package openvex

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestWrite(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := p.(plugin.Reporter)
	if r.Name() != Name || !plugin.IsOffline(p) {
		t.Errorf("name %q", r.Name())
	}
	var buf bytes.Buffer
	if err := r.Write(context.Background(), testutil.AddVulnerabilities(testutil.SampleScan()), r.Formats()[0], &buf); err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "../../../internal/vex/testdata", "https://github.com/openvex/spec/openvex_json_schema_0.2.0.json", buf.Bytes())
	s := testutil.SampleScan()
	for range 2 {
		if err := r.Write(context.Background(), s, Format, &buf); !errors.Is(err, plugin.ErrNoContent) {
			t.Errorf("nothing to say: %v", err)
		}
		s.Metadata.VulnDB = &model.VulnDB{}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
