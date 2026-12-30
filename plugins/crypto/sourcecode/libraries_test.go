package sourcecode

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// platform is what comes with the language, or with what runs it, and has no package; "*" is
// the rest of a name.
var platform = map[string][]string{
	srclang.Python:     {"crypt", "hashlib", "hmac", "ssl"},
	srclang.JavaScript: {"Bun", "crypto", "https", "tls", "subtle"},
	srclang.CSharp: {"Aes*", "ChaCha20Poly1305", "CryptoConfig", "DES*", "DSA*", "ECCurve", "ECD*", "HashAlgorithm*", "HKDF*", "HMAC*", "MD5*",
		"MLDsa*", "MLKem*", "RC2*", "Rfc2898DeriveBytes", "Rijndael*", "RSA*", "SecurityProtocolType", "SHA*", "Shake*", "SlhDsa*", "SslProtocols", "TripleDES*"},
	srclang.PHP: {"hash*", "md5*", "sha1*", "openssl_*", "OPENSSL_*", "password_*", "PASSWORD_*", "mcrypt_*", "MCRYPT_*", "sodium_*", "SODIUM_*", "crypt", "CRYPT_*", "STREAM_*"},
}

// classes are the names of a library that the rules know without its package.
var classes = map[string]map[string]string{
	srclang.JavaScript: {"KJUR": "jsrsasign", "KEYUTIL": "jsrsasign"},
	srclang.CSharp: {
		"SecurityAlgorithms": "Microsoft.IdentityModel.Tokens", "KeyDerivation": "Microsoft.AspNetCore.Cryptography.KeyDerivation",
		"Argon2d": "Konscious.Security.Cryptography", "Argon2i": "Konscious.Security.Cryptography", "Argon2id": "Konscious.Security.Cryptography",
		"CipherUtilities": "Org.BouncyCastle", "DigestUtilities": "Org.BouncyCastle", "MacUtilities": "Org.BouncyCastle", "SignerUtilities": "Org.BouncyCastle",
		"Ed25519": "Org.BouncyCastle", "X25519": "Org.BouncyCastle", "SNtruPrimeKemExtractor": "Org.BouncyCastle", "SNtruPrimeKemGenerator": "Org.BouncyCastle",
		"SNtruPrimeKeyPairGenerator": "Org.BouncyCastle", "SNtruPrimeParameters": "Org.BouncyCastle",
	},
	srclang.Rust: {"MessageDigest": "openssl", "Cipher": "openssl", "Nid": "openssl"},
}

// The libraries that the rules name have their package among those of kb, so that a project that
// has them says so also where no source is read.
func TestLibraries(t *testing.T) {
	// Go is not here: its libraries are the paths of go.yaml, and Java is in kb.
	ecosystems := map[string]string{srclang.Python: "pypi", srclang.JavaScript: "npm", srclang.CSharp: "nuget", srclang.Rust: "cargo", srclang.Ruby: "gem", srclang.PHP: "composer"}
	for lang, ecosystem := range ecosystems {
		rs := catalog[lang]
		known := kb.Imports(ecosystem)
		used := map[string]bool{}
		names := slices.Concat(slices.Collect(maps.Keys(rs.Names)), slices.Collect(maps.Keys(rs.Suffixes)), slices.Collect(maps.Values(rs.Modules)), slices.Collect(maps.Values(rs.Globals)))
		for from := range rs.Modules { // another name of the same package, or another package
			names = append(names, from)
		}
		slices.Sort(names)
		for _, name := range names {
			covers := func(library string) bool {
				library, any := strings.CutSuffix(library, "*")
				rest, ok := strings.CutPrefix(name, library)
				return ok && (any || rest == "" || strings.ContainsAny(rest[:1], "./:\\"))
			}
			in := slices.ContainsFunc(platform[lang], covers)
			for class, library := range classes[lang] {
				if covers(class) {
					used[library], in = true, true
				}
			}
			for _, l := range known {
				if covers(l) {
					used[l], in = true, true
				}
			}
			if !in {
				t.Errorf("libraries.yaml: %s: no %s package with an import for %s", lang, ecosystem, name)
			}
		}
		for _, p := range rs.Patterns {
			for _, name := range leads(p.Match) {
				in := slices.ContainsFunc(platform[lang], func(l string) bool { return name == l })
				for _, l := range known {
					if start, _, any := strings.Cut(name, "["); name == l || strings.HasPrefix(name, l+"/") || any && strings.HasPrefix(l, start) {
						used[l], in = true, true
					}
				}
				if !in {
					t.Errorf("libraries.yaml: %s: no %s package with an import for the pattern %s", lang, ecosystem, p.Match)
				}
			}
		}
		for _, l := range known {
			if !used[l] {
				t.Errorf("libraries.yaml: %s: the rules do not know %s", lang, l)
			}
		}
	}
}

var lead = regexp.MustCompile(`^\^((?:/\([\w|-]+\)|[\w@/-]|\(\?:(?:[\w@/|-]|\[\\w-\]\+)+\))+)`)

// leads returns the libraries that a pattern begins with, none if it is not about one library.
func leads(pattern string) []string {
	m := lead.FindStringSubmatch(pattern)
	if m == nil || strings.Trim(m[1], "_") == "" {
		return nil
	}
	out := []string{""}
	for _, part := range strings.SplitAfter(strings.NewReplacer("(?:", "\x00", "(", "\x00", ")", "\x00").Replace(m[1]), "\x00") {
		var next []string
		for _, before := range out {
			for _, name := range strings.Split(strings.TrimSuffix(part, "\x00"), "|") {
				next = append(next, before+name)
			}
		}
		out = next
	}
	return out
}
