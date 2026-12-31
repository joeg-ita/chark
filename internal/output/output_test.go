package output

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWriteFileIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := WriteFile(path, 0o644, func(w io.Writer) error {
		_, err := io.WriteString(w, "half a rep")
		return errors.Join(err, boom)
	})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "previous" {
		t.Errorf("the previous report was damaged: %q", b)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("temporary file left behind: %v", left)
	}
	if err := WriteFile(filepath.Join(path, "x"), 0o644, func(io.Writer) error { return nil }); err == nil {
		t.Error("report written under a file")
	}
}

func TestParseFormats(t *testing.T) {
	got, err := Parse([]string{"table", "a=x.json,b=/abs"}, "", "out")
	if err != nil || !slices.Equal(got, []Output{{"table", ""}, {"a", "out/x.json"}, {"b", "/abs"}}) {
		t.Errorf("%v, %v", got, err)
	}
	for spec, msg := range map[string]string{"=x": "empty format", "a,b=-": "only one format"} {
		if _, err := Parse([]string{spec}, "", ""); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v", spec, err)
		}
	}
}

func TestCheck(t *testing.T) {
	if err := Check([]Output{{"table", ""}}, []string{"table", "html"}); err != nil {
		t.Error(err)
	}
	if err := Check([]Output{{"pdf", ""}}, []string{"table", "html"}); err == nil || !strings.Contains(err.Error(), "available: html, table") {
		t.Errorf("err = %v", err)
	}
}
