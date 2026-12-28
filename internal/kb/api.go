package kb

import (
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/joeg-ita/chark/pkg/model"
)

// Kinds of names that the libraries take, for API.
const (
	APIHash      = "hash"
	APIMAC       = "mac"    // the hash of an HMAC
	APIPBKDF2    = "pbkdf2" // the hash of a PBKDF2
	APIHKDF      = "hkdf"   // the hash of a HKDF
	APICipher    = "cipher"
	APICurve     = "curve"
	APIECDH      = "ecdh" // the curve of a key agreement
	APIKey       = "key"  // the type of a key
	APISignature = "signature"
	APIJWA       = "jwa" // JSON Web Algorithms: RS256
	APIWeb       = "web" // Web Cryptography
	APIAny       = "any"
)

var jwa = map[string]string{
	"HS256": "HMAC-SHA-256", "HS384": "HMAC-SHA-384", "HS512": "HMAC-SHA-512",
	"RS256": "RSASSA-PKCS1-SHA-256", "RS384": "RSASSA-PKCS1-SHA-384", "RS512": "RSASSA-PKCS1-SHA-512",
	"PS256": "RSASSA-PSS-SHA-256", "PS384": "RSASSA-PSS-SHA-384", "PS512": "RSASSA-PSS-SHA-512",
	"ES256": "ECDSA-P-256-SHA-256", "ES384": "ECDSA-P-384-SHA-384", "ES512": "ECDSA-P-521-SHA-512", "ES256K": "ECDSA-secp256k1-SHA-256",
	"EdDSA": "Ed25519", "Ed25519": "Ed25519", "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87",
	"RSA1_5": "RSAES-PKCS1", "RSA-OAEP": "RSAES-OAEP-SHA-1", "RSA-OAEP-256": "RSAES-OAEP-SHA-256", "RSA-OAEP-384": "RSAES-OAEP-SHA-384", "RSA-OAEP-512": "RSAES-OAEP-SHA-512",
	"A128KW": "AES-128-KW", "A192KW": "AES-192-KW", "A256KW": "AES-256-KW", "A128GCMKW": "AES-128-GCM", "A192GCMKW": "AES-192-GCM", "A256GCMKW": "AES-256-GCM",
	"A128GCM": "AES-128-GCM", "A192GCM": "AES-192-GCM", "A256GCM": "AES-256-GCM",
	"A128CBC-HS256": "AES-128-CBC", "A192CBC-HS384": "AES-192-CBC", "A256CBC-HS512": "AES-256-CBC",
	"ECDH-ES": "ECDH", "ECDH-ES+A128KW": "ECDH", "ECDH-ES+A192KW": "ECDH", "ECDH-ES+A256KW": "ECDH", "ECDH-1PU": "ECDH", "XC20P": "XChaCha20-Poly1305",
}

// short names of OpenSSL and of the languages, in lower case and with -.
var cipherNames = regexp.MustCompile(`^(?:id-)?(bf|cast5?|des-ede3?|des3|3des|tripledes|aes|rijndael|sm4|aria|camellia|chacha20(?:-ietf)?(?:-poly1305)?|chacha20poly1305|xchacha20(?:-ietf)?-?poly1305|rc4|arcfour|arc4|rc2|des|blowfish|twofish|serpent|idea|seed|gost28147)(?:-|\d|$)`)

var blockPrimitives = []string{"block-cipher", "stream-cipher", "ae", "key-wrap"}

// API returns the algorithm of a name given to a library, in the forms of OpenSSL, of the
// languages that use it and of the web: "aes-256-cbc", "sha256", "RSA-SHA256", "prime256v1".
func API(kind, name string) (Algorithm, bool) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 60 {
		return Algorithm{}, false
	}
	switch kind {
	case APIHash, APIMAC, APIPBKDF2, APIHKDF:
		n := strings.ToLower(name)
		if kind == APIHash {
			n = strings.TrimPrefix(n, "rsa-")
		} else {
			n = strings.TrimLeft(strings.TrimPrefix(n, "hmac"), "-_")
		}
		switch n {
		case "sha512-256", "sha512-224", "sha512/256", "sha512/224", "sha512_256", "sha512_224":
			n = "SHA-512/" + n[7:]
		case "ripemd", "rmd":
			n = "RIPEMD-160"
		}
		h, ok := named[norm(n)]
		if !ok || h.Primitive != "hash" && (kind != APIHash || h.Primitive != "xof") {
			return Algorithm{}, false
		}
		switch kind {
		case APIMAC:
			return keyed("HMAC", h), true
		case APIPBKDF2:
			return keyed("PBKDF2", h), true
		case APIHKDF:
			return keyed("HKDF", h), true
		}
		return h, true
	case APICipher:
		n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		m := cipherNames.FindStringSubmatch(n)
		if m == nil {
			return Algorithm{}, false
		}
		n = strings.TrimPrefix(n, "id-")
		for _, r := range [][2]string{{"bf", "blowfish"}, {"xchacha20-ietf-", "xchacha20-"}, {"chacha20-ietf-", "chacha20-"}, {"des3", "3des"}} {
			if rest, ok := strings.CutPrefix(n, r[0]); ok {
				n = r[1] + rest
				break
			}
		}
		if rest, ok := strings.CutPrefix(n, "rijndael-"); ok { // the size is that of the block
			_, mode, _ := strings.Cut(rest, "-")
			n = strings.TrimSuffix("aes-"+mode, "-")
		}
		a, ok := Find(n)
		return a, ok && slices.Contains(blockPrimitives, a.Primitive)
	case APICurve, APIECDH:
		c, ok := curves[norm(name)]
		if !ok {
			return Algorithm{}, false
		}
		base := "EC"
		if kind == APIECDH {
			base = "ECDH"
		}
		return publicKey(base, base, map[string]string{"EC": "other", "ECDH": "key-agree"}[base]).WithCurve(c.short()), true
	case APIJWA:
		a, ok := Find(jwa[name])
		return a, ok
	case APISignature:
		if a, ok := API(APIJWA, name); ok {
			return a, true
		}
		n := strings.ToLower(name)
		if h, ok := strings.CutPrefix(n, "rsa-"); ok {
			if a, ok := API(APIHash, h); ok {
				return Find("RSASSA-PKCS1-" + a.Name)
			}
		}
		if out := javaSignature(name); len(out) == 1 && out[0].Primitive == "signature" {
			return out[0], true
		}
		return API(APIHash, name)
	case APIWeb:
		if strings.EqualFold(name, "RSASSA-PKCS1-v1_5") {
			return Find("RSASSA-PKCS1")
		}
		if strings.EqualFold(name, "RSAES-PKCS1-v1_5") {
			return Find("RSAES-PKCS1")
		}
		return Find(name)
	case APIKey:
		switch n := strings.ToLower(name); n {
		case "rsa", "rsa-pss", "dsa", "ec", "dh", "ecdsa", "ecdh", "ed25519", "ed448", "x25519", "x448", "sm2":
			return Find(n)
		case "rsa-sha2-256", "rsa-sha2-512":
			return Find("RSA")
		default:
			if a, ok := Find(name); ok && slices.Contains([]string{"ML-KEM", "ML-DSA", "SLH-DSA", "EC"}, a.Family) {
				return a, true
			}
		}
	case APIAny:
		for _, k := range []string{APICipher, APIHash, APICurve, APIKey} {
			if a, ok := API(k, name); ok {
				return a, true
			}
		}
		return Find(strings.ReplaceAll(name, "_", "-"))
	}
	return Algorithm{}, false
}

// bcClasses are the names of the classes of Bouncy Castle without the package: those of the
// version for .NET differ only in the case.
var bcClasses = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for class, alg := range javaClass {
		if strings.HasPrefix(class, "bouncycastle/") {
			out[strings.ToLower(class[strings.LastIndexByte(class, '/')+1:])] = alg
		}
	}
	return out
})

// BouncyCastle returns the algorithm of a class of Bouncy Castle, from its name alone.
func BouncyCastle(class string) (Algorithm, bool) {
	if class == "" || class[0] < 'A' || class[0] > 'Z' {
		return Algorithm{}, false // a variable
	}
	return Find(bcClasses()[strings.ToLower(class)])
}

// Unresolved is the use of an algorithm whose name the code does not say: it comes from the
// configuration, from the caller, or is made at run time.
func Unresolved(service string, ev model.Evidence) *model.CryptoAsset {
	a := Algorithm{Name: service + " chosen at run time", Algorithm: model.Algorithm{Primitive: "unknown"}}.Asset(ev)
	a.Properties = map[string]string{"chark:crypto:unresolved": "true"}
	return a
}

// JavaPart returns the algorithms of a name of the Java API of which only a part is known,
// because the rest is added at run time: "PBKDF2WithHmac", "AES/", "withRSA".
func JavaPart(service, text string) []Algorithm {
	t := strings.ToLower(text)
	name := ""
	switch service {
	case "SecretKeyFactory":
		if strings.HasPrefix(t, "pbkdf2") {
			name = "PBKDF2"
		}
	case "Mac":
		if strings.HasPrefix(t, "hmac") {
			name = "HMAC"
		}
	case "Cipher":
		name, _, _ = strings.Cut(t, "/")
		if a, ok := API(APICipher, name); !ok || a.Mode != "" {
			return nil
		}
	case "Signature":
		for _, s := range [][2]string{{"withrsaandmgf1", "RSASSA-PSS"}, {"withrsa", "RSASSA-PKCS1"}, {"withecdsa", "ECDSA"}, {"withdsa", "DSA"}} {
			if strings.Contains(t, s[0]) {
				name = s[1]
				break
			}
		}
	}
	return findAll([]string{name})
}

var tinkNames = []struct {
	re  *regexp.Regexp
	alg string
}{
	{regexp.MustCompile(`^AES(128|256)_GCM(?:_RAW)?$`), "AES-$1-GCM"},
	{regexp.MustCompile(`^AES(128|256)_GCM_SIV(?:_RAW)?$`), "AES-$1-GCM-SIV"},
	{regexp.MustCompile(`^AES(128|256)_EAX(?:_RAW)?$`), "AES-$1-EAX"},
	{regexp.MustCompile(`^AES(128|256)_CTR_HMAC_SHA256(?:_RAW)?$`), "AES-$1-CTR HMAC-SHA-256"},
	{regexp.MustCompile(`^(X?)CHACHA20_POLY1305(?:_RAW)?$`), "${1}ChaCha20-Poly1305"},
	{regexp.MustCompile(`^AES256_SIV(?:_RAW)?$`), "AES-SIV"},
	{regexp.MustCompile(`^HMAC_SHA(256|512)_`), "HMAC-SHA-$1"},
	{regexp.MustCompile(`^AES(?:256)?_CMAC`), "AES-CMAC"},
	{regexp.MustCompile(`^ECDSA_P(256|384|521)`), "ECDSA-P-$1"},
	{regexp.MustCompile(`^ED25519`), "Ed25519"},
	{regexp.MustCompile(`^RSA_SSA_PKCS1_\d+_SHA(256|512)`), "RSASSA-PKCS1-SHA-$1"},
	{regexp.MustCompile(`^RSA_SSA_PSS_\d+_SHA(256|512)`), "RSASSA-PSS-SHA-$1"},
	{regexp.MustCompile(`^ECIES_P256_`), "ECDH-P-256"},
	{regexp.MustCompile(`^DHKEM_X25519_`), "X25519"},
	{regexp.MustCompile(`^DHKEM_P(256|384|521)_`), "ECDH-P-$1"},
}

// Tink returns the algorithms of a template of keys of Tink: "AES256_GCM".
func Tink(template string) []Algorithm {
	for _, t := range tinkNames {
		if m := t.re.FindStringSubmatchIndex(template); m != nil {
			return findAll(strings.Fields(string(t.re.ExpandString(nil, t.alg, template, m))))
		}
	}
	return nil
}
