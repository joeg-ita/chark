package sourcecode

import (
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// Some projects have their own copy of an algorithm: void blowfish_encrypt(...) { }, or
// class RC4 { }. No library says it, so what counts is the name of what is defined. The names
// are only those that do not mean anything else, and that say what the code does.

// owned are the algorithms in the names, in lower case, and what they are.
var owned = []ownedName{
	{`x?cha_?cha(?:20)?_?poly(?:1305)?`, "ChaCha20-Poly1305"},
	{`xcha_?cha(?:20)?`, "XChaCha20"},
	{`cha_?cha(?:20)?`, "ChaCha20"},
	{`poly1305`, "Poly1305"},
	{`x?salsa20`, "Salsa20"},
	{`rc4|arc4|arcfour`, "RC4"},
	{`blow_?fish`, "Blowfish"},
	{`twofish`, "Twofish"},
	{`camellia`, "CAMELLIA"},
	{`aes_?(?P<n>128|192|256)`, "AES-$1"},
	{`aes|rijndael`, "AES"},
	{`des3|3des|tdes|triple_?des`, "3DES"},
	{`des`, "DES"},
	{`sm4`, "SM4"},
	{`sm3`, "SM3"},
	{`hmac_?md5`, "HMAC-MD5"},
	{`hmac_?sha_?1`, "HMAC-SHA-1"},
	{`hmac_?sha_?(?:2_)?(?P<n>224|256|384|512)`, "HMAC-SHA-$1"},
	{`hkdf(?:_?(?:hmac_?)?sha_?\d+(?:_l?\d+)?)?`, "HKDF"},
	{`pbkdf2(?:_?(?:hmac_?)?sha_?\d+)?`, "PBKDF2"},
	{`md4`, "MD4"},
	{`md5`, "MD5"},
	{`sha_?1`, "SHA-1"},
	{`sha_?512_(?:t_?)?256`, "SHA-512/256"},
	{`sha_?512_(?:t_?)?224`, "SHA-512/224"},
	{`sha_?(?:2_)?(?P<n>224|256|384|512)`, "SHA-$1"},
	{`sha3|keccak`, "SHA-3"},
	{`ripemd_?160|rmd_?160`, "RIPEMD-160"},
	{`blake2(?P<n>b|s)p?`, "BLAKE2$1"},
	{`blake3`, "BLAKE3"},
	{`sip_?hash(?:_?24)?`, "SipHash"},
	{`ed25519`, "Ed25519"},
	{`(?:curve|x)25519`, "X25519"},
	{`ed448`, "Ed448"},
	{`ecdh`, "ECDH"},
	{`dh_?key_?exchange|diffie_?hellman|dh`, "DH"},
	{`scrypt`, "scrypt"},
	{`bcrypt`, "bcrypt"},
	{`serpent`, "Serpent"},
	{`whirlpool`, "Whirlpool"},
	{`argon2(?:id|i|d)?`, "Argon2"},
	{`ml_?kem_?(?P<n>512|768|1024)`, "ML-KEM-$1"},
	{`ml_?kem`, "ML-KEM"},
	{`ml_?dsa_?(?P<n>44|65|87)`, "ML-DSA-$1"},
	{`ml_?dsa`, "ML-DSA"},
	{`slh_?dsa`, "SLH-DSA"},
}

type ownedName struct{ match, alg string }

// steps are what the functions of an algorithm do.
const steps = `(?:init|update|final|finish|starts|transform|compress|process|blocks?|encrypt|decrypt|crypt|key_?setup|iv_?setup|set_?key|expand_?key|key_?expansion|sign|verify|key_?pair|expand|extract|scalarmult|compute_shared|shared_secret|encaps|decaps)`

// parts are how the classes of an algorithm are called.
const parts = `(?:managed|engine|cipher|digest|hasher|transform|crypto|algorithm|impl|implementation|encryptor|decryptor|encrypt|decrypt|(?:cbc|ctr|ecb|gcm)_?(?:encrypt|decrypt)|aligned|signer|verifier)`

type ownedForm struct {
	function, class *regexp.Regexp
	alg             string
}

var ownedForms = func() []ownedForm {
	out := make([]ownedForm, len(owned))
	for i, n := range owned {
		// The name of the project can be before, if the rest says what the function does.
		out[i] = ownedForm{
			regexp.MustCompile(`^_*(?:(?:[a-z][a-z0-9]*_(?:[a-z0-9]+_)?)?(?:` + n.match + `)(?:_[a-z0-9]+_|_?)` + steps + prefixed(n) + `|(?:` + n.match + `))(?:_(?:c|ref|generic|internal|impl|ex|ctx|soft))?$`),
			regexp.MustCompile(`^(?:c|aead_?|[a-z]{2,8}_)?(?:` + n.match + `)(?:_?` + parts + `)?$`), n.alg,
		}
	}
	return out
}()

// prefixed lets a function that derives keys have only a prefix, as in mz_crypt_pbkdf2: its name
// is also what it does.
func prefixed(n ownedName) string {
	if n.alg != "PBKDF2" && n.alg != "HKDF" {
		return ""
	}
	return `|(?:[a-z][a-z0-9]*_){1,2}(?:` + n.match + `)`
}

// hints are parts of the names of owned, one at least in each: almost no function has one, and
// looking for them takes much less time than the expressions.
var hints = []string{"cha", "poly1305", "salsa", "rc4", "arcfour", "fish", "camellia", "aes", "rijndael", "des", "sm3", "sm4", "md", "hkdf", "pbkdf",
	"sha", "keccak", "blake", "sip", "25519", "448", "dh", "hellman", "crypt", "argon", "serpent", "whirlpool", "kem", "dsa"}

// other are the first words of the functions that use an algorithm, or ask something about it.
var other = []string{"test", "bench", "check", "print", "get", "is", "has", "can", "use", "no", "enable", "disable", "parse", "show", "dump", "run"}

var camel = regexp.MustCompile(`([a-z0-9])([A-Z][a-z])|([a-z])([A-Z])`)

// own returns the algorithm that a function or a class with this name implements.
func own(name string, class bool) (kb.Algorithm, bool) {
	if lower := strings.ToLower(name); !slices.ContainsFunc(hints, func(h string) bool { return strings.Contains(lower, h) }) {
		return kb.Algorithm{}, false
	}
	name = strings.ToLower(camel.ReplaceAllString(name, "${1}${3}_${2}${4}"))
	for _, f := range ownedForms {
		re := f.function
		if class {
			re = f.class
		}
		m := re.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		if first, _, more := strings.Cut(strings.TrimLeft(name, "_"), "_"); more && slices.Contains(other, first) {
			return kb.Algorithm{}, false
		}
		alg := f.alg
		for k, group := range re.SubexpNames() {
			if group == "n" && m[k] != "" {
				alg = strings.Replace(alg, "$1", m[k], 1)
			}
		}
		return kb.Find(alg)
	}
	return kb.Algorithm{}, false
}

// benchmark reports whether a function only measures something: void SHA1(benchmark::Bench& b).
func (m *matcher) benchmark(params span) bool {
	for k := params.from; k < params.to; k++ {
		if m.at(k).kind == ident && strings.HasPrefix(strings.ToLower(m.at(k).text), "bench") {
			return true
		}
	}
	return false
}

// keyType reports whether the name at i is a type of the keys of SSH that a switch accepts. The
// other constants after "case" are mostly there to give them a name.
func (m *matcher) keyType(i int) bool {
	return m.is(i-1, "case") && (strings.HasPrefix(m.at(i).text, "SSH_KEYTYPE_") || strings.HasPrefix(m.at(i).text, "LIBSSH2_HOSTKEY_TYPE_"))
}

// implemented reports what the file defines, in C, C++, C#, Java, Kotlin, Swift and Dart: once for each
// algorithm, whatever the number of its functions. In Java the function that has the name of an
// algorithm often only calls the library: it is not said twice. In Swift and Dart only the types are
// read, for the same reason.
func (m *matcher) implemented() {
	java := m.language == srclang.Java
	mobile := m.language == srclang.Swift || m.language == srclang.Dart
	if !mobile && m.language != srclang.C && m.language != srclang.CSharp && !java {
		return
	}
	seen, families := map[string]bool{}, map[string]bool{}
	if java || mobile {
		for _, a := range m.out.CryptoAssets {
			if a.Algorithm != nil {
				families[a.Algorithm.Family] = true
			}
		}
	}
	add := func(i int, class bool) {
		t := m.at(i)
		if t.kind != ident || m.skip[i] {
			return
		}
		if class && t.text == "BCrypt" && strings.Contains(m.lower, "bcrypt.dll") {
			return // the API of Windows that has this name, not the hash of the passwords
		}
		if a, ok := own(t.text, class); ok && !seen[a.Name] && !families[a.Family] {
			seen[a.Name] = true
			m.add(a.Asset(), t.line, t.text+", defined here", "")
		}
	}
	classes := func() {
		for i := range m.tokens {
			if !m.is(i, "class") && !(mobile && (m.is(i, "struct") || m.is(i, "enum"))) || m.at(i+1).kind != ident {
				continue
			}
			for k := i + 2; k < i+40; k++ {
				if m.is(k, "{") {
					if m.closing(k) > k+2 { // an empty class implements nothing
						add(i+1, true)
					}
					break
				}
				if m.at(k).kind != ident && !m.is(k, ":") && !m.is(k, ",") && !m.is(k, "<") && !m.is(k, ">") && !m.is(k, ".") && !m.is(k, "::") {
					break
				}
			}
		}
	}
	if java {
		classes() // its line says more than the one of a constructor
	}
	if m.language == srclang.C || java {
		for _, r := range m.regions {
			if java && m.is(r.params.from+1, ")") {
				continue // String md5() only returns a value
			}
			if !m.benchmark(r.params) {
				add(r.params.from-1, false)
				if k := r.params.from - 3; m.is(k+1, "::") && !m.is(k-1, "::") { // void CSHA1::Write(...) { }
					add(k, true)
				}
			}
		}
	}
	if !java {
		classes()
	}
}
