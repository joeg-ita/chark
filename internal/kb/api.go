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
	APIJWA       = "jwa"      // JSON Web Algorithms: RS256
	APIWeb       = "web"      // Web Cryptography
	APISodium    = "sodium"   // the functions of libsodium: crypto_secretbox_easy
	APIPKCS11    = "pkcs11"   // the mechanisms of PKCS #11: CKM_AES_GCM
	APIXML       = "xml"      // XML signature and encryption, with the URI or without
	APIPassword  = "password" // the ways to keep a password: pbkdf2_sha256
	APISSH       = "ssh"      // the types of the keys of SSH
	APIRSAScheme = "rsa-scheme"
	APIAny       = "any"
	APIConst     = "const" // the names of constants and functions: RSASSA_PSS_SHA_256
	APISuite     = "suite" // a cipher suite
	APIGroup     = "group" // a group of TLS
	APITLS       = "tls"   // a version of TLS: see TLS
	// APIJava is followed by the name of a service of the Java API.
	APIJava = "java:"
)

// services are the names of what is chosen at run time, those of the Java API if there is one.
var services = map[string]string{
	APIHash: "MessageDigest", APIMAC: "Mac", APIPBKDF2: "SecretKeyFactory", APIHKDF: "KDF", APICipher: "Cipher", APICurve: "Curve",
	APISSH: "KeyPairGenerator", APIPassword: "Password hash", APIRSAScheme: "Signature", APIXML: "Signature", APIAny: "Algorithm", APITLS: "TLS version",
	APIECDH: "KeyAgreement", APIKey: "KeyPairGenerator", APISignature: "Signature", APIJWA: "Token algorithm", APIWeb: "Algorithm", APIConst: "Algorithm",
}

// Service returns what a kind of names chooses: "Cipher". It is "" for those that are always
// in the code.
func Service(as string) string {
	if s, ok := strings.CutPrefix(as, APIJava); ok {
		return s
	}
	return services[as]
}

// Names returns the algorithms of a name, for every kind but APITLS.
func Names(as, name string) []Algorithm {
	if s, ok := strings.CutPrefix(as, APIJava); ok {
		return Java(s, name)
	}
	switch as {
	case APIConst:
		return constant(name)
	case APISuite:
		out, _ := Suite(name)
		return out
	case APIGroup:
		out, _ := Group(name)
		return out
	case APISSH:
		out, _ := SSH(name)
		return out
	}
	if a, ok := API(as, name); ok {
		return []Algorithm{a}
	}
	return nil
}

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
	"PBES2-HS256+A128KW": "PBKDF2-HMAC-SHA-256", "PBES2-HS384+A192KW": "PBKDF2-HMAC-SHA-384", "PBES2-HS512+A256KW": "PBKDF2-HMAC-SHA-512",
	"ECDH-ES": "ECDH", "Ed448": "Ed448", "C20P": "ChaCha20-Poly1305", "ECDH-ES+A128KW": "ECDH", "ECDH-ES+A192KW": "ECDH", "ECDH-ES+A256KW": "ECDH", "ECDH-1PU": "ECDH", "ECDH-1PU+A128KW": "ECDH", "ECDH-1PU+A192KW": "ECDH", "ECDH-1PU+A256KW": "ECDH", "XC20P": "XChaCha20-Poly1305",
}

func jwaNorm(s string) string { return strings.ReplaceAll(norm(s), "+", "") }

// jwaNames are the same as constants: RSA_OAEP_256, MLDSA65.
var jwaNames = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for n, alg := range jwa {
		out[jwaNorm(n)] = alg
	}
	return out
})

// short names of OpenSSL and of the languages, in lower case and with -.
var cipherNames = regexp.MustCompile(`^(?:id-)?(bf|cast5?|des-ede3?|des3|3des|tripledes|aes|rijndael|sm4|aria|camellia|chacha20(?:-ietf)?(?:-poly1305)?|chacha20poly1305|xchacha20(?:-ietf)?-?poly1305|rc4|arcfour|arc4|rc2|des|blowfish|twofish|serpent|idea|seed|gost28147)(?:-|\d|$)`)

var blockPrimitives = []string{"block-cipher", "stream-cipher", "ae", "key-wrap"}

// naming is a form of the names of a library, and the algorithm.
type naming struct {
	re  *regexp.Regexp
	alg string
}

// forms makes the list from pairs of expression and algorithm; the first that matches counts.
func forms(prefix, suffix string, pairs ...string) []naming {
	var out []naming
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, naming{regexp.MustCompile(prefix + "(?:" + pairs[i] + ")" + suffix), pairs[i+1]})
	}
	return out
}

const p11Hash = `(SHA_?1|SHA(?:224|256|384|512)|SHA3_(?:224|256|384|512)|MD5|MD2|RIPEMD160)`

var apiNames = map[string][]naming{
	// The constants, with capital letters, are not a use.
	APISodium: forms(`^(?:sodium_)?crypto_`, `(?:_[a-z0-9_]+)?$`,
		`secretbox_xchacha20poly1305|secretstream|aead_xchacha20poly1305`, "XChaCha20-Poly1305",
		`secretbox`, "XSalsa20-Poly1305",
		`aead_chacha20poly1305`, "ChaCha20-Poly1305",
		`aead_aes256gcm`, "AES-256-GCM",
		`aead_aegis(128l|256)`, "AEGIS-$1",
		`(?:scalarmult|core)_(?:ristretto255|ed25519)`, "",
		`box|kx|scalarmult|scalarmult_(?:base|curve25519|curve25519_base)`, "X25519",
		`sign`, "Ed25519",
		`pwhash_scryptsalsa208sha256`, "scrypt",
		`pwhash`, "Argon2",
		`kdf_hkdf_sha(256|512)`, "HKDF-SHA-$1",
		`generichash|kdf`, "BLAKE2b",
		`shorthash`, "SipHash",
		`auth_hmacsha(256|512)`, "HMAC-SHA-$1",
		`auth|auth_hmacsha512256`, "HMAC-SHA-512",
		`onetimeauth`, "Poly1305",
		`hash_sha(256|512)`, "SHA-$1",
		`hash`, "SHA-512",
		`stream_(x?)chacha20`, "${1}ChaCha20",
		`stream|stream_x?salsa20\d*`, "Salsa20",
		`kem_mlkem768|kem_xwing`, "ML-KEM-768",
	),
	APIPKCS11: forms(`^(?:CKM_|_)?`, `$`,
		`AES_KEY_WRAP`, "AES-KW",
		`AES_KEY_WRAP_(?:PAD|KWP|PKCS7)`, "AES-KWP",
		`AES_CMAC(?:_GENERAL)?`, "AES-CMAC",
		`AES_GMAC`, "AES-GMAC",
		`(AES|DES3?|CAMELLIA|ARIA|SEED|RC2|CAST5|CAST128|BLOWFISH|TWOFISH|IDEA)_(ECB|CBC|CTR|OFB|GCM|CCM|CFB)\d*(?:_PAD)?`, "$1-$2",
		`(AES|DES3?|CAMELLIA|ARIA|SEED|RC2|RC4|CAST5|CAST128|BLOWFISH|TWOFISH|IDEA)(?:_KEY_GEN)?`, "$1",
		p11Hash+`_HMAC(?:_GENERAL)?`, "HMAC-$1",
		p11Hash+`_RSA_PKCS_PSS`, "RSASSA-PSS-$1",
		p11Hash+`_RSA_PKCS`, "RSASSA-PKCS1-$1",
		`RSA_PKCS_OAEP(?:_TPM_1_1)?`, "RSAES-OAEP",
		`RSA_PKCS_PSS`, "RSASSA-PSS",
		`RSA_PKCS`, "RSASSA-PKCS1",
		`RSA|RSA_X_509|RSA_\w*KEY_PAIR_GEN`, "RSA",
		`ECDSA_`+p11Hash, "ECDSA-$1",
		`ECDSA`, "ECDSA",
		`ECDH1_(?:COFACTOR_)?DERIVE`, "ECDH",
		`EC(?:DSA)?_KEY_PAIR_GEN|EC`, "EC",
		`EDDSA|EC_EDWARDS(?:_KEY_PAIR_GEN)?`, "Ed25519",
		`DSA_`+p11Hash, "DSA-$1",
		`DSA(?:_KEY_PAIR_GEN|_PARAMETER_GEN)?`, "DSA",
		`(?:X9_42_)?DH(?:_PKCS)?(?:_KEY_PAIR_GEN|_PARAMETER_GEN|_DERIVE)?`, "DH",
		`PKCS5_PBKD2`, "PBKDF2",
		`HKDF_\w+`, "HKDF",
		`ML_(KEM|DSA)(?:_KEY_PAIR_GEN)?`, "ML-$1",
		p11Hash, "$1",
	),
	APIXML: forms(`(?i)^(?:http://www\.w3\.org/[\w/]*(?:xmldsig|xmlenc)(?:-more|11)?#)?`, `$`,
		`rsa-1[_-]5|rsa-pkcs1`, "RSAES-PKCS1",
		`rsa-oaep(?:-mgf1p)?`, "RSAES-OAEP",
		`(sha(?:3-)?\d+)-rsa-mgf1`, "RSASSA-PSS-$1",
		`rsa-(sha\d+|md5|ripemd160)`, "RSASSA-PKCS1-$1",
		`(ecdsa|dsa)-(sha(?:3-)?\d+)`, "$1-$2",
		`hmac-(sha\d+|md5|ripemd160)`, "HMAC-$1",
		`(?:eddsa-)?(ed25519|ed448)`, "$1",
		`(ml-dsa-\d+)`, "$1",
		`aes(128|192|256)-(cbc|gcm)`, "AES-$1-$2",
		`kw-aes(128|192|256)`, "AES-$1-KW",
		`tripledes-cbc|des3-cbc|kw-(?:tripledes|des3)`, "3DES-CBC",
		`(sha(?:3-)?\d+|md5|ripemd160)`, "$1",
	),
	APIPassword: forms(`(?i)^(?:django_)?`, `$`,
		`bcrypt(?:_?sha256)?`, "bcrypt",
		`(argon2|scrypt)(?:id|i|d)?`, "$1",
		`(?:ldap_)?pbkdf2[_:]?(sha\d+)(?::\d+)?`, "PBKDF2-HMAC-$1",
		`pbkdf2`, "PBKDF2-HMAC-SHA-256",
		`scrypt:[\d:]+`, "scrypt",
		`(?:ldap_)?(md5|sha1|sha256|sha512)_?crypt|(?:apr|hex|salted)_(md5|sha1|sha256|sha512)(?:_crypt)?`, "$1$2",
		`(?:ldap_salted_|ldap_|salted_|unsalted_)?(md5|sha1|sha256|sha512)`, "$1",
		`des_crypt`, "DES",
		`nthash|lmhash`, "MD4",
	),
	APIRSAScheme: forms(`^`, `$`,
		`pkcs1_oaep`, "RSAES-OAEP",
		`pss`, "RSASSA-PSS",
		`pss-(\w+)`, "RSASSA-PSS-$1",
		`pkcs1`, "RSASSA-PKCS1",
		`pkcs1-(\w+)`, "RSASSA-PKCS1-$1",
	),
}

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
		alg, ok := jwa[name]
		if !ok {
			alg = jwaNames()[jwaNorm(name)]
		}
		return Find(alg)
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
		case "ecc", "ec2":
			return Find("EC")
		case "rsa", "rsa-pss", "dsa", "ec", "dh", "ecdsa", "ecdh", "ed25519", "ed448", "x25519", "x448", "sm2":
			return Find(n)
		case "rsa-sha2-256", "rsa-sha2-512":
			return Find("RSA")
		default:
			if a, ok := Find(name); ok && slices.Contains([]string{"ML-KEM", "ML-DSA", "SLH-DSA", "EC"}, a.Family) {
				return a, true
			}
		}
	case APISodium, APIPKCS11, APIXML, APIPassword, APIRSAScheme:
		if kind == APISodium && !strings.Contains(name, "_") {
			return sodium(name)
		}
		for _, t := range apiNames[kind] {
			if m := t.re.FindStringSubmatchIndex(name); m != nil {
				return Find(string(t.re.ExpandString(nil, t.alg, name, m)))
			}
		}
	case APISSH:
		if as, ok := SSH(name); ok && len(as) == 1 {
			return as[0], true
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

var tinkNames = []naming{
	{regexp.MustCompile(`^AES(128|256)_GCM(?:_RAW)?$`), "AES-$1-GCM"},
	{regexp.MustCompile(`^AES(128|256)_GCM_HKDF_`), "AES-$1-GCM HKDF-SHA-256"},
	{regexp.MustCompile(`^XAES_256_GCM_`), "AES-256-GCM"},
	{regexp.MustCompile(`^HKDF_SHA256$`), "HKDF-SHA-256"},
	{regexp.MustCompile(`^ML_DSA_(44|65|87)`), "ML-DSA-$1"},
	{regexp.MustCompile(`^SLH_DSA_SHA2_128S`), "SLH-DSA-SHA2-128s"},
	{regexp.MustCompile(`^X_WING_`), "ML-KEM-768 X25519"},
	{regexp.MustCompile(`^AES(128|256)_GCM_SIV(?:_RAW)?$`), "AES-$1-GCM-SIV"},
	{regexp.MustCompile(`^AES(128|256)_EAX(?:_RAW)?$`), "AES-$1-EAX"},
	{regexp.MustCompile(`^AES(128|256)_CTR_HMAC_SHA256(?:_RAW|_4KB|_1MB)?$`), "AES-$1-CTR HMAC-SHA-256"},
	{regexp.MustCompile(`^(X?)CHACHA20_POLY1305(?:_RAW)?$`), "${1}ChaCha20-Poly1305"},
	{regexp.MustCompile(`^AES256_SIV(?:_RAW)?$`), "AES-SIV"},
	{regexp.MustCompile(`^HMAC_SHA(256|512)(?:_|$)`), "HMAC-SHA-$1"},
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
