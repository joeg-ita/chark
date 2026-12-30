package kb

import (
	"slices"
	"strings"
	"testing"
)

func list(as []Algorithm) string {
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return strings.Join(out, " + ")
}

var kinds = []string{APIHash, APIMAC, APIPBKDF2, APIHKDF, APICipher, APICurve, APIECDH, APIKey, APISignature, APIJWA, APIWeb, APISodium, APIPKCS11, APIXML, APIPassword, APISSH, APIRSAScheme, APIAny, APIConst, APISuite, APISuites, APIGroup, APITLS}

func TestJavaTable(t *testing.T) {
	for _, libs := range javaLibs {
		for _, l := range libs {
			for class, members := range l.classes {
				if len(members) == 0 {
					t.Errorf("%s/%s means nothing", l.root, class)
				}
				for name, m := range members {
					at := l.root + "/" + class + "." + name
					for _, alg := range strings.Fields(m.Alg) {
						if _, ok := Find(alg); !ok {
							t.Errorf("%s: unknown algorithm %q", at, alg)
						}
					}
					if (m.Alg == "") == (m.As == "") {
						t.Errorf("%s: an algorithm or a kind", at)
					}
					if m.As != "" && !slices.Contains(kinds, m.As) && !strings.HasPrefix(m.As, APIJava) {
						t.Errorf("%s: unknown kind %q", at, m.As)
					}
					if m.Name != "" && !Known(m.As, m.Name) {
						t.Errorf("%s: unknown name %q", at, m.Name)
					}
					if m.As != "" && m.Arg != nil && Service(m.As) == "" && m.As != APISuite && m.As != APIGroup {
						t.Errorf("%s: no name for what is chosen at run time", at)
					}
				}
			}
		}
	}
}

func TestJavaAPI(t *testing.T) {
	for in, want := range map[string]string{
		"com/auth0/jwt/algorithms/Algorithm.HMAC256":              "HMAC-SHA-256",
		"com/auth0/jwt/algorithms/Algorithm.sign":                 "",
		"shaded/com/nimbusds/jose/JWSAlgorithm.PS384":             "RSA-PSS-SHA-384",
		"com/nimbusds/jose/JWSAlgorithm.new":                      "jwa 0 true",
		"com/nimbusds/jose/JWSAlgorithm/RS256.getName":            "RSA-PKCS1-1.5-SHA-256", // JWSAlgorithm.RS256.getName()
		"dev/whyoleg/cryptography/algorithms/AES$GCM$Companion.x": "",
		"dev/whyoleg/cryptography/algorithms/AES$GCM.Companion":   "AES-GCM",
		"org/mindrot/jbcrypt/BCrypt.hashpw":                       "bcrypt",
		"com/goterl/lazysodium/LazySodiumJava.cryptoSignKeypair":  "Ed25519",
		"com/goterl/lazysodium/LazySodiumJava.getSodium":          "",
		"org/jose4j/jws/JsonWebSignature.setAlgorithmHeaderValue": "jwa 0 false",
		"dev/paseto/jpaseto/Pasetos$V1.PUBLIC":                    "RSA-PSS-SHA-384",
		"com/acme/Algorithm.HMAC256":                              "",
		"com/auth0/jwt/JWT.create":                                "",
		"Main.main":                                               "",
	} {
		class, member, _ := strings.Cut(in, ".")
		u, ok := JavaAPI(class, member)
		got := list(u.Algs)
		switch {
		case !ok:
			got = ""
		case u.Algs == nil && u.Name != "":
			got = list(Names(u.As, u.Name))
		case u.Algs == nil:
			got = u.As + " " + string(rune('0'+u.Arg)) + " " + map[bool]string{true: "true", false: "false"}[u.Quiet]
		}
		if got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
	if r := JavaRoot("x/org/jose4j/jws/A"); r != "jose4j" || JavaRoot("com/acme/A") != "" {
		t.Errorf("root %q", r)
	}
	if !JavaAny("org/mindrot/jbcrypt/BCrypt") || JavaAny("org/jose4j/jws/JsonWebSignature") || JavaAny("com/acme/A") {
		t.Error("any member")
	}
	for in, want := range map[string]bool{
		"\x01\x00\x21com/auth0/jwt/algorithms/Algorithm": true, "Lorg/jose4j/jws/X;": true, "org/jose4j": false, "org/jose4jx/a": false,
		"com/auth0/jwks/A": false, "": false, "a//b": false, "x-auth0/jwt/A": true,
	} {
		if HasJavaAPI([]byte(in)) != want {
			t.Errorf("hint for %q", in)
		}
	}
}

func TestConstants(t *testing.T) {
	for in, want := range map[string]string{
		"RSASSA_PSS_SHA_256": "RSA-PSS-SHA-256", "SigningAlgorithmSpecX": "", "sha256Hex": "SHA-256", "SHA_512_256": "SHA-512/256", "SHA3_384": "SHA3-384",
		"AES_128_CBC_HMAC_SHA_256": "AES-128-CBC + HMAC-SHA-256", "AES_256_GCM": "AES-256-GCM", "ECDSA_P256_SHA256": "ECDSA-P-256-SHA-256", "ECDSAP384SHA512": "ECDSA-P-384-SHA-512",
		"ED25519": "Ed25519", "X25519": "X25519", "secp256k1": "EC-secp256k1", "SLH_DSA_SHAKE_128F": "SLH-DSA-SHAKE-128f", "ML_DSA_65": "ML-DSA-65",
		"X25519MLKEM768": "ML-KEM-768 + X25519", "KEM_XWING": "ML-KEM-768 + X25519", "RSA_OAEP_256": "RSA-OAEP-SHA-256", "group14_sha256": "FFDH-2048",
		"HMAC_SHA1_96": "HMAC-SHA-1", "ALG_AES_256_GCM_IV12_TAG16_HKDF_SHA512_COMMIT_KEY": "AES-256-GCM + HKDF-SHA-512",
		"getName": "", "values": "", "NONE": "", strings.Repeat("a", 101): "",
	} {
		if got := list(Names(APIConst, in)); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"cryptoSecretBoxEasy": "XSalsa20-Poly1305", "CryptoAEADAES256GCMEncrypt": "AES-256-GCM", "cryptoAeadXChaCha20Poly1305IetfEncrypt": "XChaCha20-Poly1305",
		"cryptoPwHash": "Argon2", "CryptoSignBytes": "", "crypto_sign_detached": "Ed25519", "randomBytesBuf": "",
	} {
		if got := list(Names(APISodium, in)); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
	if list(Names(APISuite, "TLS_AES_128_GCM_SHA256")) == "" || list(Names(APIGroup, "x25519")) != "X25519" || list(Names(APISSH, "aes128-ctr")) != "AES-128-CTR" ||
		list(Names(APIJava+"Mac", "HmacMD5")) != "HMAC-MD5" || Names(APIHash, "foo") != nil || !Known(APITLS, "SSL_3_0") || Known(APITLS, "foo") {
		t.Error("kinds of names")
	}
	if Service(APIJava+"Mac") != "Mac" || Service(APICipher) != "Cipher" || Service(APISodium) != "" {
		t.Error("services")
	}
}

func TestGo(t *testing.T) {
	for in, want := range map[string]string{
		"crypto/internal/fips140/ecdsa.Sign[go.shape.x]": "ECDSA",
		"crypto/rsa.init":    "",
		"crypto.SHA3_256":    "SHA3-256",
		"crypto.SignMessage": "",
		"github.com/golang-jwt/jwt/v5.SigningMethodRS256.Alg":                             "RSA-PKCS1-1.5-SHA-256",
		"github.com/golang-jwt/jwt.(*SigningMethodHMAC).Sign":                             "",
		"github.com/dgrijalva/jwt-go/v4.SigningMethodES256":                               "ECDSA-P-256-SHA-256",
		"gopkg.in/square/go-jose%2ev2.HS256":                                              "HMAC-SHA-256",
		"gopkg.in/go-jose/go-jose.v2.A256GCM":                                             "AES-256-GCM",
		"github.com/cloudflare/circl/sign/mldsa/mldsa65.(*PublicKey).Bytes":               "ML-DSA-65",
		"github.com/cloudflare/circl/sign/mldsa/mldsa65.init.0":                           "",
		"github.com/cloudflare/circl/sign/mldsa/mldsa65.ErrContextTooLong":                "",
		"github.com/cloudflare/circl/sign/mldsa/mldsa65":                                  "",
		"github.com/consensys/gnark-crypto/ecc/secp256r1/ecdsa.GenerateKey":               "ECDSA-P-256",
		"github.com/miscreant/miscreant%2ego.NewAESCMACSIV":                               "AES-SIV",
		"type:.eq.github.com/fernet/fernet-go.Key":                                        "",
		"golang.org/x/crypto/openpgp/packet.CipherCAST5":                                  "CAST5",
		"google.golang.org/genproto/googleapis/cloud/kms/v1.CryptoKeyVersion_HMAC_SHA256": "HMAC-SHA-256",
		"github.com/acme/tool.Sign":                                                       "",
	} {
		if got := list(Go(in)); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"github.com/golang-jwt/jwt/v5": "jwt", "github.com/dgrijalva/jwt-go": "jwt", "gopkg.in/square/go-jose.v2": "jose", "github.com/minio/sha256-simd": "sha256",
		"golang.org/x/crypto/argon2": "argon2", "crypto": "crypto", "github.com/miscreant/miscreant.go": "miscreant", "github.com/russellhaering/goxmldsig": "dsig",
	} {
		if got := GoName(in); got != want {
			t.Errorf("name of %s = %q, want %q", in, got, want)
		}
	}
	// The table is written with the main names, without versions.
	for _, keys := range []map[string]string{golang.Functions, golang.Packages} {
		for k := range keys {
			if GoPath(k) != k {
				t.Errorf("%s is never found: it becomes %s", k, GoPath(k))
			}
		}
	}
	for k, members := range golang.Members {
		if GoPath(k) != k {
			t.Errorf("%s is never found", k)
		}
		for _, m := range members {
			if m.Alg == "" && !slices.Contains(kinds, m.As) {
				t.Errorf("%s: unknown kind %q", k, m.As)
			}
		}
	}
	for from, to := range golang.Modules {
		if GoPath(from) != to || GoPath(to) != to {
			t.Errorf("%s becomes %s", from, GoPath(from))
		}
	}
}
