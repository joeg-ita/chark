package keystore

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var defaults = []string{"", "changeit"}

func read(t *testing.T, name string, passwords []string) *Store {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Read(context.Background(), b, passwords)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return s
}

// The files of testdata were made by keytool of JDK 21, except plain.p12.
func TestRead(t *testing.T) {
	for _, c := range []struct{ file, format, want string }{
		{"modern.p12", PKCS12, "cert server, cert ec, key server, key ec"},
		{"trust.p12", PKCS12, "cert trusted"},
		{"legacy.p12", PKCS12, "cert legacy, key legacy"}, // RC2 and 3DES
		{"plain.p12", PKCS12, "cert plain, key plain"},    // openssl, nothing encrypted
		{"old.jks", JKS, "cert old, key old, cert trusted"},
		{"store.jceks", JCEKS, ""},
	} {
		s := read(t, c.file, defaults)
		if s.Format != c.format || s.Locked || (s.Password == nil || *s.Password != "changeit") && c.file != "plain.p12" {
			t.Errorf("%s: %+v", c.file, s)
		}
		var got []string
		for _, e := range s.Entries {
			if e.Encrypted != (e.Kind != Certificate && c.file != "plain.p12") {
				t.Errorf("%s %s: encrypted = %v", c.file, e.Alias, e.Encrypted)
			}
			if e.Kind == SecretKey {
				got = append(got, "secret "+e.Alias)
				continue
			}
			x, err := x509.ParseCertificate(e.Certificate)
			if err != nil {
				t.Errorf("%s %s: %v", c.file, e.Alias, err)
				continue
			}
			cn, _, _ := strings.Cut(x.Subject.CommonName, ".")
			if e.Alias != cn && e.Alias != "trusted" && e.Alias != "z" {
				t.Errorf("%s: the certificate of %s is that of %s", c.file, e.Alias, cn)
			}
			got = append(got, map[Kind]string{Certificate: "cert ", PrivateKey: "key "}[e.Kind]+e.Alias)
		}
		if c.file == "store.jceks" { // the order of the entries is that of a hash table
			if !slices.Contains(got, "secret sec") || !strings.Contains(s.Truncated, "sec") {
				t.Errorf("%s: %v %q", c.file, got, s.Truncated)
			}
			continue
		}
		slices.Sort(got)
		want := strings.Split(c.want, ", ")
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.file, got, want)
		}
	}
}

func TestLocked(t *testing.T) {
	s := read(t, "locked.p12", defaults)
	if !s.Locked || s.Password != nil || len(s.Entries) != 1 || s.Entries[0].Kind != PrivateKey || s.Entries[0].Certificate != nil {
		t.Errorf("%+v", s)
	}
	if s := read(t, "locked.p12", []string{"changeit", "notdefault"}); s.Locked || *s.Password != "notdefault" || len(s.Entries) != 2 {
		t.Errorf("with the password: %+v", s)
	}
	if s := read(t, "old.jks", []string{"x"}); s.Password != nil || len(s.Entries) != 3 {
		t.Errorf("the certificates of a JKS store need no password: %+v", s)
	}
}

// A damaged file gives an error or fewer entries, never a panic or a long wait.
func TestDamaged(t *testing.T) {
	files, err := filepath.Glob("testdata/*")
	if err != nil || len(files) != 7 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n := 0; n < len(b); n += 1 + len(b)/200 {
			_, _ = Read(context.Background(), b[:n], nil)
			x := bytes.Clone(b)
			x[n] ^= 0xff
			_, _ = Read(context.Background(), x, nil)
		}
	}
	for _, x := range []string{"", "0", "hello", "\xfe\xed\xfe\xed", "\xfe\xed\xfe\xed\x00\x00\x00\x09\x00\x00\x00\x00",
		"\xfe\xed\xfe\xed\x00\x00\x00\x02\xff\xff\xff\xff", "\xfe\xed\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"} {
		if _, err := Read(context.Background(), []byte(x), defaults); err == nil {
			t.Errorf("%q accepted", x)
		}
	}
	if _, err := Read(context.Background(), []byte("hello"), nil); !errors.Is(err, ErrFormat) {
		t.Error(err)
	}
	if !Magic([]byte("\xce\xce\xce\xce")) || Magic([]byte("PK")) {
		t.Error("magic")
	}
}

func raw(t *testing.T, v any) asn1.RawValue {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return asn1.RawValue{FullBytes: b}
}

// The file chooses the iterations: it must not be able to keep the scanner busy.
func TestIterationLimit(t *testing.T) {
	type pbe struct {
		Salt       []byte
		Iterations int
	}
	type two struct{ KDF, Cipher algorithm }
	start := time.Now()
	for _, n := range []int{0, -1, 1 << 40} {
		for _, alg := range []algorithm{
			{oidPBE3DES, raw(t, pbe{[]byte("salt"), n})},
			{oidPBES2, raw(t, two{algorithm{oidPBKDF2, raw(t, pbe{[]byte("salt"), n})}, algorithm{oidAES256, raw(t, make([]byte, 16))}})},
		} {
			if _, err := decrypt(alg, make([]byte, 16), "x"); err == nil || !strings.Contains(err.Error(), "limit") {
				t.Errorf("%d: %v", n, err)
			}
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Error("too slow")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b, _ := os.ReadFile("testdata/modern.p12")
	if _, err := Read(ctx, b, defaults); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestUnsupported(t *testing.T) {
	type pbe struct {
		Salt       []byte
		Iterations int
	}
	type two struct{ KDF, Cipher algorithm }
	type kdf struct {
		Salt       []byte
		Iterations int
		PRF        algorithm
	}
	null := asn1.RawValue{FullBytes: []byte{5, 0}}
	iv := raw(t, make([]byte, 16))
	good := raw(t, pbe{[]byte("salt"), 1})
	for _, alg := range []algorithm{
		{oidData, good}, {oidData, null}, {oidPBES2, null}, {oidPBES2, raw(t, two{algorithm{oidPBKDF2, null}, algorithm{oidAES256, iv}})},
		{oidPBES2, raw(t, two{algorithm{oidPBKDF2, good}, algorithm{oidAES256, null}})}, {oidPBES2, raw(t, two{algorithm{oidPBKDF2, good}, algorithm{oidData, iv}})},
		{oidPBES2, raw(t, two{algorithm{oidPBKDF2, raw(t, kdf{nil, 1, algorithm{oidData, null}})}, algorithm{oidAES256, iv}})},
	} {
		if _, _, err := pbeCipher(alg, "x"); err == nil {
			t.Errorf("%v accepted", alg.OID)
		}
	}
	for _, prf := range []asn1.ObjectIdentifier{oidHMACSHA1, oidHMACSHA256, oidHMACSHA384, oidHMACSHA512} {
		for _, c := range []asn1.ObjectIdentifier{oidAES128, oidAES192, oidAES256} {
			if _, _, err := pbeCipher(algorithm{oidPBES2, raw(t, two{algorithm{oidPBKDF2, raw(t, kdf{[]byte("s"), 1, algorithm{prf, null}})}, algorithm{c, iv}})}, "x"); err != nil {
				t.Errorf("%v %v: %v", prf, c, err)
			}
		}
	}
	if _, err := decrypt(algorithm{oidPBERC2128, good}, make([]byte, 7), "x"); err == nil {
		t.Error("a part that is not made of blocks was accepted")
	}
}
