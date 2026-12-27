package native

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestRoundTrip(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := p.(plugin.Reporter)
	if r.Name() != Name || !plugin.IsOffline(p) || len(r.Formats()) != 1 || r.Formats()[0] != Format {
		t.Errorf("name %q, formats %v", r.Name(), r.Formats())
	}
	in := testutil.SampleScan()
	var buf bytes.Buffer
	if err := r.Write(context.Background(), in, Format, &buf); err != nil {
		t.Fatal(err)
	}
	first := buf.String()
	out, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Components, out.Components) || !reflect.DeepEqual(in.Relationships, out.Relationships) ||
		!reflect.DeepEqual(in.Metadata, out.Metadata) {
		t.Errorf("the scan read back differs:\n%s", first)
	}
}

func TestReadErrors(t *testing.T) {
	for doc, msg := range map[string]string{
		"not json":         "reading chark-json",
		`{"schema":"999"}`: `schema "999" not supported`,
	} {
		if _, err := Read(strings.NewReader(doc)); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("Read(%q) = %v, want %q", doc, err, msg)
		}
	}
}

func TestUnknownOption(t *testing.T) {
	if _, err := Factory(map[string]any{"nope": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
