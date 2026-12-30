package sourcecode

import (
	resyntax "regexp/syntax"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// Every rule must name something that exists.
func TestRules(t *testing.T) {
	kinds := []string{kb.APIHash, kb.APIMAC, kb.APIPBKDF2, kb.APIHKDF, kb.APICipher, kb.APICurve, kb.APIECDH, kb.APIKey, kb.APISignature, kb.APIJWA, kb.APIWeb, kb.APIAny, kb.APISodium, kb.APIPKCS11, kb.APIXML, kb.APIPassword, kb.APISSH, kb.APIRSAScheme, kb.APITLS, kb.APIConst, kb.APISuite, kb.APISuites, kb.APIGroup, kb.APIBotan, kb.APIPointy}
	for name := range catalog[srclang.Dart].Names {
		if !strings.Contains(name, ".") { // every name of a file could be of that package
			t.Errorf("Dart: %s is a whole package", name)
		}
	}
	for lang, rs := range catalog {
		if _, ok := syntaxes[lang]; !ok {
			t.Errorf("%s: no syntax", lang)
		}
		check := func(name string, r rule) {
			if r.Alg == "" && r.TLS == "" && r.Mode == "" && r.As == "" && kb.Service(r.Run) == "" && !r.None {
				t.Errorf("%s: %s means nothing", lang, name)
			}
			for _, alg := range strings.Fields(r.Alg) {
				if _, ok := kb.Find(alg); !ok {
					t.Errorf("%s: %s: unknown algorithm %q", lang, name, alg)
				}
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
			if _, ok := kb.API(r.As, r.Default); r.Default != "" && !ok && len(kb.Names(r.As, r.Default)) == 0 {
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
		for n, r := range rs.Methods {
			check(n, r)
			if len(rs.MethodsOf[n]) == 0 {
				t.Errorf("%s: %s is a method of anything", lang, n)
			}
		}
		for _, p := range slices.Concat(rs.Patterns, rs.Strings) {
			if p.As == "" {
				r := rule{Alg: p.Alg, TLS: p.TLS, Mode: p.Mode}
				if p.Name != "" || p.Alg+p.TLS+p.Mode+p.Run == "" || p.Run != "" && !slices.Contains(kinds, p.Run) {
					t.Errorf("%s: pattern %s", lang, p.Match)
				}
				if p.Alg+p.TLS+p.Mode != "" && !strings.Contains(p.Alg+p.TLS, "$") {
					check(p.Match, r)
				}
				continue
			}
			if p.Alg+p.TLS+p.Mode+p.Run != "" || !slices.Contains(kinds, p.As) || p.re.NumSubexp() < 1 || p.Name == "" && p.re.NumSubexp() > 1 {
				t.Errorf("%s: pattern %s", lang, p.Match)
			}
		}
		for from := range rs.Modules {
			if to := rs.module(from); rs.module(to) != to {
				t.Errorf("%s: module %s: %s has another name", lang, from, to)
			}
		}
	}
	for _, l := range []string{srclang.Java, srclang.Python, srclang.JavaScript, srclang.CSharp, srclang.C, srclang.PHP, srclang.Go, srclang.Rust, srclang.Ruby, srclang.Swift, srclang.Dart, srclang.Elixir} {
		if catalog[l] == nil {
			t.Errorf("%s: no rules", l)
		}
	}
}

var javaServices = []string{"Cipher", "Signature", "Mac", "MessageDigest", "KeyAgreement", "KeyFactory", "KeyGenerator", "KeyPairGenerator", "KEM", "KDF", "SecretKeyFactory", "SSLContext", "SecureRandom", "KeyTemplates"}

// Every name of owned has one of the hints, also without the "_" that can be left out or that
// own adds between small and capital letters.
func TestHints(t *testing.T) {
	var names func(r *resyntax.Regexp) []string
	names = func(r *resyntax.Regexp) []string {
		switch r.Op {
		case resyntax.OpLiteral:
			return []string{string(r.Rune)}
		case resyntax.OpEmptyMatch:
			return []string{""}
		case resyntax.OpCharClass:
			return []string{string(r.Rune[0])}
		case resyntax.OpCapture, resyntax.OpPlus:
			return names(r.Sub[0])
		case resyntax.OpQuest:
			return append(names(r.Sub[0]), "")
		case resyntax.OpAlternate:
			var out []string
			for _, s := range r.Sub {
				out = append(out, names(s)...)
			}
			return out
		case resyntax.OpConcat:
			out := []string{""}
			for _, s := range r.Sub {
				var next []string
				for _, a := range out {
					for _, b := range names(s) {
						next = append(next, a+b)
					}
				}
				out = next
			}
			return out
		}
		t.Fatalf("not expected in owned: %s", r)
		return nil
	}
	for _, o := range owned {
		r, err := resyntax.Parse(o.match, resyntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names(r) {
			for _, n := range []string{n, strings.ReplaceAll(n, "_", "")} {
				if !slices.ContainsFunc(hints, func(h string) bool { return strings.Contains(n, h) }) {
					t.Errorf("%s: no hint for %s", o.match, n)
				}
			}
		}
	}
}
