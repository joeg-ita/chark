package sourcecode

import (
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// Every rule must name something that exists.
func TestRules(t *testing.T) {
	kinds := []string{kb.APIHash, kb.APIMAC, kb.APIPBKDF2, kb.APIHKDF, kb.APICipher, kb.APICurve, kb.APIECDH, kb.APIKey, kb.APISignature, kb.APIJWA, kb.APIWeb, kb.APIAny}
	for lang, rs := range catalog {
		if _, ok := syntaxes[lang]; !ok {
			t.Errorf("%s: no syntax", lang)
		}
		check := func(name string, r rule) {
			if r.Alg == "" && r.TLS == "" && r.Mode == "" && r.As == "" && !r.None {
				t.Errorf("%s: %s means nothing", lang, name)
			}
			if _, ok := kb.Find(r.Alg); r.Alg != "" && !ok {
				t.Errorf("%s: %s: unknown algorithm %q", lang, name, r.Alg)
			}
			if _, ok := kb.TLS(r.TLS); r.TLS != "" && !ok {
				t.Errorf("%s: %s: unknown version of TLS %q", lang, name, r.TLS)
			}
			service, java := strings.CutPrefix(r.As, "java:")
			if r.As != "" && !(java && slices.Contains(javaServices, service)) && !slices.Contains(kinds, r.As) {
				t.Errorf("%s: %s: unknown kind %q", lang, name, r.As)
			}
			if r.As != "" && r.Arg == nil && r.Key == nil {
				t.Errorf("%s: %s: no argument", lang, name)
			}
			if _, ok := kb.API(r.As, r.Default); r.Default != "" && !ok {
				t.Errorf("%s: %s: unknown default %q", lang, name, r.Default)
			}
		}
		for n, r := range rs.Names {
			check(n, r)
		}
		if (rs.Types == nil) != (rs.TypesOf == "") {
			t.Errorf("%s: types", lang)
		}
		for n, r := range rs.Types {
			check(n, r)
		}
		for n, r := range rs.Suffixes {
			check(n, r)
		}
		for _, p := range rs.Patterns {
			if !slices.Contains(kinds, p.As) || p.re.NumSubexp() != 1 {
				t.Errorf("%s: pattern %s", lang, p.Match)
			}
		}
	}
	for _, l := range []string{srclang.Java, srclang.Python, srclang.JavaScript, srclang.CSharp, srclang.C, srclang.PHP, srclang.Go, srclang.Rust, srclang.Ruby} {
		if catalog[l] == nil {
			t.Errorf("%s: no rules", l)
		}
	}
	for as := range services {
		if !slices.Contains(kinds, as) {
			t.Errorf("service %s", as)
		}
	}
}

var javaServices = []string{"Cipher", "Signature", "Mac", "MessageDigest", "KeyAgreement", "KeyFactory", "KeyGenerator", "KeyPairGenerator", "KEM", "KDF", "SecretKeyFactory", "SSLContext", "SecureRandom", "KeyTemplates"}
