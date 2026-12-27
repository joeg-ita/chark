package vulndb_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb"
)

func zipped(t *testing.T, lines ...string) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(strings.Join(lines, "\n"))); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

func TestImport(t *testing.T) {
	t.Parallel()
	st := pgtest.Store(t)
	const (
		header = `{"format":"chark-vulndb/1","feeds":1}`
		npm    = `{"feed":"npm","updatedAt":"%s","checkedAt":"2026-12-20T00:00:00Z","records":1}`
		record = `{"key":"p","data":{"id":"%s"}}`
	)
	at := func(day, id string) []string {
		return []string{header, strings.Replace(npm, "%s", "2026-12-"+day+"T00:00:00Z", 1), strings.Replace(record, "%s", id, 1)}
	}
	has := func(id string) {
		t.Helper()
		if r, err := st.Advisories(ctx, "npm", []string{"p"}); err != nil || len(r) != 1 || !strings.Contains(string(r[0].Data), id) {
			t.Errorf("%s, %v; want %s", r, err, id)
		}
	}
	if loaded, _, err := vulndb.Import(ctx, st, zipped(t, at("10", "a")...), false); err != nil || len(loaded) != 1 {
		t.Fatal(loaded, err)
	}
	if _, skipped, err := vulndb.Import(ctx, st, zipped(t, at("09", "old")...), false); err != nil || len(skipped) != 1 {
		t.Errorf("older: %v, %v", skipped, err)
	}
	has(`"a"`)
	if _, skipped, err := vulndb.Import(ctx, st, zipped(t, at("09", "old")...), true); err != nil || len(skipped) != 0 {
		t.Errorf("forced: %v, %v", skipped, err)
	}
	has("old")
	for name, lines := range map[string][]string{
		"empty":           {""},
		"another format":  {`{"format":"chark-vulndb/9","feeds":1}`},
		"unknown feed":    {header, `{"feed":"cargo","records":0}`},
		"no feed":         {header},
		"cut":             at("11", "new")[:2],
		"cut and skipped": at("01", "older")[:2],
		"not JSON":        append(at("11", "new")[:2], "x"),
		"incomplete kev":  {header, `{"feed":"kev","records":1}`, `{"data":{}}`},
		"another kev":     {header, `{"feed":"kev","records":1}`, `{"key":"CVE-1","data":[]}`},
		"another euvd":    {header, `{"feed":"euvd","records":1}`, `{"key":"CVE-1","data":{}}`},
		"no id":           {header, `{"feed":"npm","updatedAt":"2027-01-01T00:00:00Z","records":1}`, `{"key":"p","data":{}}`},
		"incomplete epss": {header, `{"feed":"epss","records":1}`, `{"kev":{}}`},
	} {
		if _, _, err := vulndb.Import(ctx, st, zipped(t, lines...), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	has("old")
	if _, _, err := vulndb.Import(ctx, st, strings.NewReader("x"), false); err == nil {
		t.Error("not compressed: accepted")
	}
}

func TestSignature(t *testing.T) {
	t.Parallel()
	private, public, err := vulndb.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	s, err := vulndb.NewSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vulndb.NewVerifier(public)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := vulndb.Digest(strings.NewReader("snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(digest, sig); err != nil {
		t.Error(err)
	}
	// Each signature counts: one that is good does not save the other.
	private2, _, err := vulndb.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := vulndb.NewSigner(private2)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s2.Sign(digest)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]string
	if err := errors.Join(json.Unmarshal(sig, &a), json.Unmarshal(other, &b)); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ed25519", "mldsa65", "context"} {
		for _, value := range []string{b[k] + "", "!", ""} {
			if value == a[k] {
				continue // the context is the same for all
			}
			m := map[string]string{"ed25519": a["ed25519"], "mldsa65": a["mldsa65"], "context": a["context"]}
			m[k] = value
			forged, _ := json.Marshal(m)
			if err := v.Verify(digest, forged); !errors.Is(err, vulndb.ErrSignature) {
				t.Errorf("%s = %.10q: %v", k, value, err)
			}
		}
	}
	if err := v.Verify(slices.Concat(digest, []byte{0}), sig); !errors.Is(err, vulndb.ErrSignature) {
		t.Errorf("another file: %v", err)
	}
	if err := v.Verify(digest, []byte("x")); !errors.Is(err, vulndb.ErrSignature) {
		t.Errorf("not a signature: %v", err)
	}
	for _, k := range [][]byte{[]byte("x"), public, []byte(`{"type":"chark-vulndb-private-key","ed25519":"AA==","mldsa65":"AA=="}`)} {
		if _, err := vulndb.NewSigner(k); err == nil {
			t.Errorf("private key %.40q accepted", k)
		}
	}
	for _, k := range [][]byte{[]byte("x"), private, []byte(`{"type":"chark-vulndb-public-key","ed25519":"AA==","mldsa65":"AA=="}`)} {
		if _, err := vulndb.NewVerifier(k); err == nil {
			t.Errorf("public key accepted")
		}
	}
}
