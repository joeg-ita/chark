package secrets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	one, two := b.Seal("token", "here"), b.Seal("token", "here")
	if bytes.Equal(one, two) || bytes.Contains(one, []byte("token")) {
		t.Errorf("sealed: %x, %x", one, two)
	}
	if got, err := b.Open(one, "here"); got != "token" || err != nil {
		t.Errorf("open: %q, %v", got, err)
	}
	other, _ := New(bytes.Repeat([]byte{2}, 32))
	changed := bytes.Clone(one)
	changed[len(changed)-1] ^= 1
	for name, fn := range map[string]func() (string, error){
		"another context": func() (string, error) { return b.Open(one, "there") },
		"another key":     func() (string, error) { return other.Open(one, "here") },
		"changed":         func() (string, error) { return b.Open(changed, "here") },
		"truncated":       func() (string, error) { return b.Open(one[:5], "here") },
	} {
		if got, err := fn(); got != "" || !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if _, err := New([]byte("short")); err == nil {
		t.Error("short key accepted")
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if _, err := Load(p); err == nil {
		t.Error("missing file accepted")
	}
	for content, ok := range map[string]bool{strings.Repeat("0a", 32) + "\n": true, strings.Repeat("0a", 31): false, "not hexadecimal": false, "": false} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); (err == nil) != ok || err != nil && content != "" && strings.Contains(err.Error(), content) {
			t.Errorf("%q: %v", content, err)
		}
	}
}
