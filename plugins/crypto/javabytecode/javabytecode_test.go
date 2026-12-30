package javabytecode

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func detect(t *testing.T, name string, b []byte) (*model.Partial, error) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := p.(plugin.CryptoDetector)
	in := plugintest.NewInput(name, b, nil)
	if !d.Match(in.File()) {
		t.Fatalf("%s not matched", name)
	}
	return d.Detect(context.Background(), in)
}

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// byMethod lists what was found in each method: "AES-GCM".
func byMethod(p *model.Partial) map[string]string {
	out := map[string]string{}
	for _, a := range p.CryptoAssets {
		for _, e := range a.Evidence {
			m := e.Symbol[strings.LastIndexByte(e.Symbol, '.')+1:]
			out[m] = strings.TrimPrefix(out[m]+", "+a.Name, ", ")
		}
	}
	return out
}

// The classes of testdata were compiled by javac 21 for Java 17.
func TestJavaAPI(t *testing.T) {
	p, err := detect(t, "Crypto.class", load(t, "Crypto.class"))
	if err != nil {
		t.Fatal(err)
	}
	got := byMethod(p)
	for m, want := range map[string]string{
		"literal": "AES-GCM", "defaults": "AES-ECB-PKCS5", "withProvider": "RSA-OAEP-SHA-256", "withNewProvider": "MD5",
		"constant": "SHA-512", "staticField": "HMAC-SHA-384", "instanceField": "SHA3-256",
		"ternary": "ECDSA-SHA-256, RSA-PKCS1-1.5-SHA-1", "branches": "Ed25519, RSA-PKCS1-1.5-SHA-384",
		"rsa": "RSA-3072", "ec": "EC-P-384", "rsaSpec": "RSA-1024", "aes": "AES-256",
		"runtime": "MessageDigest chosen at run time", "wrapper": "", "wrapped": "SHA-384",
		"tls": "TLS 1.3", "loop": "X25519, PBKDF2-HMAC-SHA-256, Cipher chosen at run time", "lambda$lambda$0": "HMAC-MD5",
	} {
		if got[m] != want {
			t.Errorf("%s: %q, want %q", m, got[m], want)
		}
		delete(got, m)
	}
	if s := got["protocols"]; s != "TLS 1.2, TLS 1.0, ECDH, RSA-PKCS1-1.5, AES-128-CBC, HMAC-SHA-1" {
		t.Errorf("protocols: %q", s)
	}
	if delete(got, "protocols"); len(got) > 0 {
		t.Errorf("more than expected: %v", got)
	}
	for _, a := range p.CryptoAssets {
		if e := a.Evidence[0]; a.Name == "AES-GCM" && (e.Symbol != "com.acme.Crypto.literal" || e.Line != 20 || e.Context != "Cipher AES/GCM/NoPadding" || e.Location != "Crypto.class") {
			t.Errorf("evidence: %+v", e)
		}
	}
}

func TestLibraryClasses(t *testing.T) {
	p, err := detect(t, "Bouncy.class", load(t, "Bouncy.class"))
	if err != nil {
		t.Fatal(err)
	}
	if got := byMethod(p); got["cipher"] != "AES" || got["digest"] != "RIPEMD-160" || len(got) != 2 {
		t.Errorf("%v", got)
	}
	// Inside the library itself it is not a use.
	b := load(t, "Bouncy.class")
	d := detector{}
	if d.Match(plugintest.NewInput("org/bouncycastle/Bouncy.class", b, nil).File()) {
		t.Error("a class of the library matches")
	}
	relocated := strings.Replace(string(b), "com/acme/Bouncy", "org/conscrypt/A", 1)
	if p, err := detect(t, "x.class", []byte(relocated)); err != nil || p != nil {
		t.Errorf("%v %v", p, err)
	}
}

// The two ways in which the compiler joins strings must give the same results.
func TestTinkAndJoinedNames(t *testing.T) {
	for _, file := range []string{"Tink.class", "Tink8.class"} {
		p, err := detect(t, file, load(t, file))
		if err != nil {
			t.Fatal(err)
		}
		got := byMethod(p)
		for m, want := range map[string]string{
			"create": "Ed25519", "call": "X25519", "template": "AES-256-GCM", "field": "XChaCha20-Poly1305",
			"suffix": "PBKDF2", "middle": "RSA-PKCS1-1.5", "mode": "AES", "unknown": "Mac chosen at run time",
			"known": "HMAC-SHA-256", "builder": "HMAC",
		} {
			if got[m] != want {
				t.Errorf("%s: %s: %q, want %q", file, m, got[m], want)
			}
		}
		if len(got) != 10 {
			t.Errorf("%s: more than expected: %v", file, got)
		}
	}
}

func TestText(t *testing.T) {
	x := &text{}
	x.add(value{strs: []string{strings.Repeat("a", maxText+1)}})
	x.add(value{text: &text{fixed: "b", partial: true}})
	if v := x.value(); v.strs != nil || v.text.fixed != "b" {
		t.Errorf("%+v", v.text)
	}
	in := &interpreter{class: &class{recipes: []string{"a\x01b\x01", "a\x02b\x01"}}}
	if v := in.join(0, []value{{strs: []string{"x"}}}); v.strs != nil || v.text != nil {
		t.Errorf("an argument is missing: %+v", v)
	}
	if v := in.join(1, []value{{strs: []string{"x"}}}); v.text == nil || v.text.fixed != "abx" {
		t.Errorf("%+v", v)
	}
	if v := in.join(2, nil); v.strs != nil || v.text != nil {
		t.Errorf("%+v", v)
	}
	if v := union(value{}, value{text: x}); v.text != x {
		t.Error("lost at a branch")
	}
}

func TestNothingToFind(t *testing.T) {
	p, err := detect(t, "Plain.class", load(t, "Plain.class")) // it has the names only in a string
	if err != nil || len(p.CryptoAssets) != 0 {
		t.Errorf("%+v, %v", p, err)
	}
	if p, err := detect(t, "x.class", []byte("\xca\xfe\xba\xbe nothing")); p != nil || err != nil {
		t.Errorf("%+v, %v", p, err)
	}
	d := detector{}
	for name, b := range map[string]string{"a.class": "MZ", "a.txt": "\xca\xfe\xba\xbe", "module-info.class": "\xca\xfe\xba\xbe"} {
		if d.Match(plugintest.NewInput(name, []byte(b), nil).File()) {
			t.Errorf("%s matches", name)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

// A damaged class gives an error or fewer results, never a panic.
func TestDamaged(t *testing.T) {
	for _, file := range []string{"Crypto.class", "Tink.class", "Tink8.class"} {
		damage(t, load(t, file))
	}
	if _, err := detect(t, "x.class", []byte("\xca\xfe\xba\xbe\x00\x00\x00\x41\x00\xffjavax/crypto/")); err == nil {
		t.Error("damaged class accepted")
	}
}

func damage(t *testing.T, b []byte) {
	t.Helper()
	changes := []byte{0xff, 0x01, 0xaa, 0xab, 0xc4}
	for n := range b {
		_, _ = parseClass(b[:n])
		c := append([]byte{}, b...)
		c[n] ^= changes[n%len(changes)]
		if cl, err := parseClass(c); err == nil {
			report(run(cl), "x")
		}
	}
}

// A class made to exhaust the memory: many locals, then a switch with a state for each target.
func TestTooComplex(t *testing.T) {
	var code []byte
	for i := range 10000 {
		code = append(code, 0x03, 0xc4, 0x36, byte(i>>8), byte(i)) // iconst_0, wide istore i
	}
	code = append(code, 0x03, 0xaa) // iconst_0, tableswitch
	for len(code)%4 != 0 {
		code = append(code, 0)
	}
	word := func(n int) { code = append(code, byte(n>>24), byte(n>>16), byte(n>>8), byte(n)) }
	word(0)
	word(0)
	word(2999)
	for i := range 3000 {
		word(20000 + i)
	}
	big := &class{name: "A", methods: []*method{{name: "a", desc: "()V", code: code}}}
	start := time.Now()
	if in := run(big); in.work <= maxWork {
		t.Errorf("work = %d", in.work)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it took %s", d)
	}
	if in := run(&class{methods: []*method{{desc: "()V", code: make([]byte, maxCode+1)}}}); in.work <= maxWork {
		t.Error("a method longer than the JVM allows was analyzed")
	}
	// What is ordinary is far from the limit.
	c, err := parseClass(load(t, "Crypto.class"))
	if err != nil {
		t.Fatal(err)
	}
	if in := run(c); in.work > maxWork/100 {
		t.Errorf("work = %d for a small class", in.work)
	}
}

func BenchmarkClass(b *testing.B) {
	c, err := os.ReadFile("testdata/Crypto.class")
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		cl, _ := parseClass(c)
		report(run(cl), "x")
	}
}

func TestArguments(t *testing.T) {
	for desc, want := range map[string]string{
		"()V": "V", "(IJ)Z": "I J Z", "([Ljava/lang/String;[[I)Ljava/lang/Object;": "[Ljava/lang/String; [[I Ljava/lang/Object;", "": "V", "(L": "L V", "([": "[ V",
	} {
		p, r := arguments(desc)
		if got := strings.Join(append(p, r), " "); got != want {
			t.Errorf("%q: %q, want %q", desc, got, want)
		}
	}
}

// The stack holds values, and a long counts as two of them.
func TestStack(t *testing.T) {
	v := func(s string) value { return value{strs: []string{s}} }
	long := value{strs: []string{"L"}, wide: true}
	for _, c := range []struct {
		op   byte
		in   []value
		want string
	}{
		{87, []value{v("a"), v("b")}, "a"}, {88, []value{v("a"), v("b"), v("c")}, "a"}, {88, []value{v("a"), long}, "a"}, {89, []value{v("a")}, "aa"},
		{90, []value{v("a"), v("b")}, "bab"}, {91, []value{v("a"), v("b"), v("c")}, "cabc"}, {91, []value{long, v("c")}, "cLc"}, {92, []value{v("a"), v("b")}, "abab"},
		{92, []value{long}, "LL"}, {93, []value{v("a"), v("b"), v("c")}, "bcabc"}, {93, []value{v("a"), long}, "LaL"}, {94, []value{long, long}, "LLL"}, {95, []value{v("a"), v("b")}, "ba"},
	} {
		st := &state{stack: c.in}
		stackOp(st, c.op)
		got := ""
		for _, x := range st.stack {
			got += x.strs[0]
		}
		if got != c.want {
			t.Errorf("%d: %q, want %q", c.op, got, c.want)
		}
	}
}

// Libraries.class was compiled with the published jars.
func TestLibraries(t *testing.T) {
	p, err := detect(t, "Libraries.class", load(t, "Libraries.class"))
	if err != nil {
		t.Fatal(err)
	}
	got := byMethod(p)
	for m, want := range map[string]string{
		"constant": "ECDSA-P-521-SHA-512", "method": "HMAC-SHA-256", "create": "ECDSA", "named": "SHA-384", "member": "SHA-512", "enumeration": "HMAC-SHA-224",
		"argument": "RSA-PSS-SHA-512", "runtime": "Token algorithm chosen at run time", "wrapped": "ECDSA-P-256-SHA-256",
		"password": "PBES1, 3DES-CBC, MD5", "hash": "bcrypt", "sodium": "XSalsa20-Poly1305", "bouncy": "ZUC",
	} {
		if got[m] != want {
			t.Errorf("%s: %q, want %q", m, got[m], want)
		}
		delete(got, m)
	}
	if len(got) > 0 {
		t.Errorf("more than expected: %v", got)
	}
	// The class that javac makes for the switch only compares.
	if p, err := detect(t, "Libraries$1.class", load(t, "Libraries$1.class")); err != nil || p != nil && len(p.CryptoAssets) > 0 {
		t.Errorf("switch: %v %v", p, err)
	}
}

// What is taken from a library says which one; the Java API is part of the platform.
func TestCalledAPI(t *testing.T) {
	for file, want := range map[string]string{"Libraries.class": "org.mindrot.jbcrypt.BCrypt.hashpw", "Tink.class": "com.google.crypto.tink.KeyTemplates.get", "Bouncy.class": "org.bouncycastle.crypto.engines.AESEngine", "Crypto.class": ""} {
		p, err := detect(t, file, load(t, file))
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, a := range p.CryptoAssets {
			for _, e := range a.Evidence {
				found[e.API] = true
			}
		}
		if !found[want] || want == "" && len(found) != 1 {
			t.Errorf("%s: %v, want %q", file, found, want)
		}
	}
}
