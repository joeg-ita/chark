package kb

import (
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
)

func names(as []Algorithm) string {
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return strings.Join(out, " + ")
}

// Every name that the data refers to exists.
func TestData(t *testing.T) {
	check := func(where string, list ...string) {
		for _, n := range list {
			if a, ok := Find(n); !ok || a.Primitive == "" || a.Family == "" {
				t.Errorf("%s: %q is %+v", where, n, a)
			}
		}
	}
	for k, v := range ssh {
		check("ssh "+k, v...)
	}
	for k, v := range groups {
		check("group "+k, v...)
	}
	for k, v := range javaClass {
		check(k, v)
	}
	for k, v := range golang.Functions {
		check(k, strings.Fields(v)...)
	}
	for k, v := range golang.Packages {
		check(k, strings.Fields(v)...)
	}
	for pkg, members := range golang.Members {
		for _, m := range members {
			check(pkg+" "+m.Match, strings.Fields(m.Alg)...)
		}
	}
	for _, l := range libs.Libraries {
		for _, p := range l.Provides {
			check(strings.Join(l.Packages, ","), p.Algorithms...)
			if p.Since != "" {
				if _, err := versions.Compare(l.Ecosystem, p.Since, p.Since); err != nil {
					t.Error(err)
				}
			}
		}
	}
	for _, o := range libs.Others {
		if o.Why == "" || len(o.Packages) == 0 {
			t.Errorf("others: %v: no reason, or no name", o.Packages)
		}
	}
	// A canonical name leads back to the same algorithm.
	for _, a := range named {
		if b, ok := Find(a.Name); !ok || b.ID() != a.ID() {
			t.Errorf("%s leads to %s", a.Name, b.Name)
		}
	}
}

func TestFind(t *testing.T) {
	for in, want := range map[string]string{
		"sha256": "SHA-256", "SHA": "SHA-1", "SHA-512/256": "SHA-512/256", "sha2-256": "SHA-256",
		"aes256-gcm": "AES-256-GCM", "AES_128": "AES-128", "aes-256-cbc": "AES-256-CBC", "AES-GCM-SIV": "AES-GCM-SIV", "DES-EDE3-CBC": "3DES-CBC", "Rijndael": "AES",
		"AES-CBC-PKCS5Padding": "AES-CBC-PKCS5",
		"RSA-2048":             "RSA-2048", "RSASSA-PKCS1-SHA-256": "RSA-PKCS1-1.5-SHA-256", "RSA-PSS-SHA-512-4096": "RSA-PSS-SHA-512-4096", "RSAES-OAEP": "RSA-OAEP",
		"ECDSA-P-256-SHA-256": "ECDSA-P-256-SHA-256", "ECDSA-SHA-512/256": "ECDSA-SHA-512/256", "ECDSA-secp256k1": "ECDSA-secp256k1", "ECDSA-brainpoolP256r1": "ECDSA-brainpoolP256r1",
		"prime256v1": "EC-P-256", "X25519": "X25519", "ed25519": "Ed25519", "Curve25519": "X25519", "EC-X448": "X448", "ECDH": "ECDH", "DiffieHellman": "FFDH", "DH-2048": "FFDH-2048",
		"PBKDF2-HMAC-SHA256": "PBKDF2-HMAC-SHA-256", "HMAC-SHA1": "HMAC-SHA-1", "HKDF-SHA-256": "HKDF-SHA-256", "mlkem768": "ML-KEM-768",
		"AES-100": "", "FOO": "", "": "", "RSA-FOO": "", "HMAC-FOO": "", "HMAC-AES": "", "AES-CBC-Weird": "", "ECGOST3410": "", "RSA-SHA-1-SHA-1": "",
	} {
		a, ok := Find(in)
		if ok != (want != "") || ok && a.Name != want {
			t.Errorf("Find(%q) = %q %v, want %q", in, a.Name, ok, want)
		}
	}
}

func TestLevels(t *testing.T) {
	for in, want := range map[string][2]int{ // -1: not known
		"AES": {-1, -1}, "AES-128-GCM": {128, 1}, "AES-256": {256, 5}, "3DES-CBC": {112, 0}, "SHA-1": {63, 0}, "SHA-256": {128, 2},
		"RSA": {-1, 0}, "RSA-512": {0, 0}, "RSA-2048": {112, 0}, "RSA-4096": {128, 0}, "RSASSA-PSS-SHA-1-3072": {63, 0},
		"ECDSA-P-384": {192, 0}, "ECDSA-P-384-SHA-1": {63, 0}, "X25519": {128, 0}, "ML-KEM-768": {192, 3}, "ML-DSA": {-1, -1}, "ECIES": {-1, 0},
	} {
		a, _ := Find(in)
		got := [2]int{-1, -1}
		if a.ClassicalLevel != nil {
			got[0] = *a.ClassicalLevel
		}
		if a.QuantumLevel != nil {
			got[1] = *a.QuantumLevel
		}
		if got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}

func TestSizeAndCurve(t *testing.T) {
	find := func(n string) Algorithm { a, _ := Find(n); return a }
	for _, c := range []struct {
		got  Algorithm
		want string
	}{
		{find("RSA").WithSize(3072), "RSA-3072"}, {find("RSA-2048").WithSize(3072), "RSA-2048"}, {find("AES").WithSize(256), "AES-256"},
		{find("AES").WithSize(100), "AES"}, {find("EC").WithSize(384), "EC-P-384"}, {find("EC").WithSize(100), "EC"}, {find("SHA-256").WithSize(1), "SHA-256"},
		{find("AES-CBC").WithSize(128), "AES-128-CBC"}, {find("EC").WithCurve("1.3.132.0.35"), "EC-P-521"}, {find("ECDSA-SHA-256").WithCurve("secp256r1"), "ECDSA-P-256-SHA-256"},
		{find("EC").WithCurve("nope"), "EC"}, {find("ECDH").WithCurve("X25519"), "X25519"},
	} {
		if c.got.Name != c.want {
			t.Errorf("%s, want %s", c.got.Name, c.want)
		}
	}
}

func TestJava(t *testing.T) {
	for _, c := range []struct{ service, name, want string }{
		{"Cipher", "AES/GCM/NoPadding", "AES-GCM"}, {"Cipher", "AES_256/CBC/PKCS5Padding", "AES-256-CBC-PKCS5"}, {"Cipher", "AES", "AES-ECB-PKCS5"},
		{"Cipher", "AES/CFB64/NoPadding", "AES-CFB64"}, {"Cipher", "DESede/CBC/NoPadding", "3DES-CBC"}, {"Cipher", "RC4", "RC4"}, {"Cipher", "ChaCha20-Poly1305", "ChaCha20-Poly1305"},
		{"Cipher", "RSA", "RSA-PKCS1-1.5"}, {"Cipher", "RSA/ECB/PKCS1Padding", "RSA-PKCS1-1.5"}, {"Cipher", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA-OAEP-SHA-256"},
		{"Cipher", "RSA/ECB/OAEPPadding", "RSA-OAEP"}, {"Cipher", "RSA/ECB/NoPadding", "RSA-raw"}, {"Cipher", "AESWrap", "AES-KW"}, {"Cipher", "AESWrapPad", "AES-KWP"},
		{"Cipher", "PBEWithMD5AndDES", "PBES1 + DES-CBC + MD5"}, {"Cipher", "PBEWithHmacSHA256AndAES_128", "PBES2 + AES-128-CBC + SHA-256"},
		{"Cipher", "PBEWITHSHA256AND256BITAES-CBC-BC", "PBES1 + AES-256-CBC + SHA-256"}, {"Cipher", "PBEWithSHA1AndRC2_40", "PBES1 + RC2-CBC + SHA-1"},
		{"Cipher", "PBEWithSHA1AndRC4_128", "PBES1 + RC4 + SHA-1"}, {"Cipher", "PBEWithMD5AndTripleDES", "PBES1 + 3DES-CBC + MD5"},
		{"Cipher", "2.16.840.1.101.3.4.2.1", "SHA-256"}, {"Cipher", "Acme/X/Y", "Acme/X/Y"}, {"Cipher", "no\nname", ""},
		{"Signature", "SHA256withRSA", "RSA-PKCS1-1.5-SHA-256"}, {"Signature", "SHA256withRSA/PSS", "RSA-PSS-SHA-256"}, {"Signature", "SHA512withRSAandMGF1", "RSA-PSS-SHA-512"},
		{"Signature", "NONEwithRSA", "RSA-PKCS1-1.5"}, {"Signature", "SHA3-256withECDSA", "ECDSA-SHA3-256"}, {"Signature", "SHA256withPLAIN-ECDSA", "ECDSA-SHA-256"},
		{"Signature", "SHA256withECDSAinP1363Format", "ECDSA-SHA-256"}, {"Signature", "RSASSA-PSS", "RSA-PSS"}, {"Signature", "DSS", "DSA-SHA-1"}, {"Signature", "SHA1withDSA", "DSA-SHA-1"},
		{"Signature", "EdDSA", "EdDSA"}, {"Signature", "Ed448", "Ed448"}, {"Signature", "ML-DSA-65", "ML-DSA-65"}, {"Signature", "SM3withSM2", "SM2-SM3"},
		{"MessageDigest", "SHA", "SHA-1"}, {"Mac", "HmacSHA512", "HMAC-SHA-512"}, {"Mac", "HmacPBESHA1", "HMAC-SHA-1"}, {"Mac", "HmacFoo", "HmacFoo"}, {"Mac", "AESCMAC", "AES-CMAC"},
		{"KeyGenerator", "AES", "AES"}, {"SecretKeyFactory", "PBKDF2WithHmacSHA1", "PBKDF2-HMAC-SHA-1"}, {"SecretKeyFactory", "PBKDF2WithHmacSHA1And8BIT", "PBKDF2-HMAC-SHA-1"},
		{"SecretKeyFactory", "PBEWithMD5AndDES", "PBES1 + DES-CBC + MD5"}, {"KeyAgreement", "ECDHwithSHA256KDF", "ECDH"}, {"KeyAgreement", "DH", "FFDH"}, {"KeyAgreement", "X25519", "X25519"},
		{"KeyPairGenerator", "XDH", "ECDH"}, {"KeyPairGenerator", "EdDSA", "EdDSA"}, {"KeyFactory", "EC", "EC"}, {"KEM", "ML-KEM", "ML-KEM"},
		{"SecureRandom", "SHA1PRNG", "SHA1PRNG"}, {"SecureRandom", "NativePRNG", ""},
	} {
		if got := names(Java(c.service, c.name)); got != c.want {
			t.Errorf("%s %s = %q, want %q", c.service, c.name, got, c.want)
		}
	}
	if a := Java("Cipher", "RSA")[0]; a.Primitive != "pke" || a.ID() == Java("Signature", "NONEwithRSA")[0].ID() {
		t.Error("encryption and signature with RSA are the same asset")
	}
	if !JavaService("Cipher") || JavaService("KeyStore") {
		t.Error("services")
	}
}

func TestSuites(t *testing.T) {
	for in, want := range map[string]string{
		"TLS_AES_128_GCM_SHA256":                "AES-128-GCM + HKDF-SHA-256",
		"TLS_CHACHA20_POLY1305_SHA256":          "ChaCha20-Poly1305 + HKDF-SHA-256",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "ECDH + RSA-PKCS1-1.5 + AES-128-GCM + SHA-256",
		"ECDHE-ECDSA-AES256-GCM-SHA384":         "ECDH + ECDSA + AES-256-GCM + SHA-384",
		"ECDHE-RSA-CHACHA20-POLY1305":           "ECDH + RSA-PKCS1-1.5 + ChaCha20-Poly1305",
		"AES128-SHA":                            "RSA-PKCS1-1.5 + AES-128-CBC + HMAC-SHA-1",
		"TLS_RSA_WITH_AES_256_CBC_SHA256":       "RSA-PKCS1-1.5 + AES-256-CBC + HMAC-SHA-256",
		"DHE-RSA-AES256-SHA":                    "FFDH + RSA-PKCS1-1.5 + AES-256-CBC + HMAC-SHA-1",
		"DES-CBC3-SHA":                          "RSA-PKCS1-1.5 + 3DES-CBC + HMAC-SHA-1",
		"SSL_RSA_WITH_3DES_EDE_CBC_SHA":         "RSA-PKCS1-1.5 + 3DES-CBC + HMAC-SHA-1",
		"SSL_RSA_WITH_RC4_128_MD5":              "RSA-PKCS1-1.5 + RC4 + HMAC-MD5",
		"TLS_DHE_DSS_WITH_AES_128_CBC_SHA":      "FFDH + DSA + AES-128-CBC + HMAC-SHA-1",
		"TLS_RSA_WITH_NULL_SHA":                 "RSA-PKCS1-1.5 + HMAC-SHA-1",
		"TLS_ECDH_anon_WITH_AES_128_CBC_SHA":    "ECDH + AES-128-CBC + HMAC-SHA-1",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8":    "ECDH + ECDSA + AES-128-CCM",
		"HIGH":                                  "", "TLS_FOO_WITH_AES_128_CBC_SHA": "", "AES128-FOO": "",
	} {
		as, ok := Suite(in)
		if got := names(as); got != want || ok != (want != "") {
			t.Errorf("%s = %q %v, want %q", in, got, ok, want)
		}
	}
}

func TestProtocolNames(t *testing.T) {
	for in, want := range map[string]string{"TLSv1.2": "TLS 1.2", "TLSv1_3": "TLS 1.3", "TLSv1": "TLS 1.0", "SSLv3": "SSL 3.0", "TLS": "TLS", "DTLSv1.2": "DTLS 1.2", "TLSv9": ""} {
		a, ok := TLS(in)
		if ok != (want != "") || ok && a.Name != want {
			t.Errorf("%s: %+v %v", in, a, ok)
		}
	}
	if a := SSHProtocol(); a.Name != "SSH 2.0" || a.Protocol.Type != "ssh" {
		t.Errorf("%+v", a)
	}
	for in, want := range map[string]string{"aes256-gcm@openssh.com": "AES-256-GCM", "hmac-sha2-256-etm@openssh.com": "HMAC-SHA-256", "mlkem768x25519-sha256": "ML-KEM-768 + X25519 + SHA-256",
		"ssh-ed25519-cert-v01@openssh.com": "Ed25519", "ssh-rsa": "RSA-PKCS1-1.5-SHA-1", "nope": ""} {
		if as, ok := SSH(in); names(as) != want || ok != (want != "") {
			t.Errorf("SSH %s = %s", in, names(as))
		}
	}
	for in, want := range map[string]string{"X25519MLKEM768": "X25519 + ML-KEM-768", "x25519": "X25519", "prime256v1": "ECDH-P-256", "ffdhe2048": "FFDH-2048", "nope": ""} {
		if as, ok := Group(in); names(as) != want || ok != (want != "") {
			t.Errorf("group %s = %s", in, names(as))
		}
	}
}

func TestOthers(t *testing.T) {
	if a, ok := OID("1.2.840.113549.1.1.11"); !ok || a.Name != "RSA-PKCS1-1.5-SHA-256" || a.OID == "" {
		t.Errorf("OID: %+v", a)
	}
	if _, ok := OID("1.2.3"); ok || !CurveOID("1.3.132.0.34") || CurveOID("1.2.3") {
		t.Error("unknown OIDs")
	}
	if a, ok := JavaClass("shaded/org/bouncycastle/crypto/engines/AESEngine"); !ok || a.Name != "AES" {
		t.Errorf("class: %+v", a)
	}
	for _, c := range []string{"com/acme/AESEngine", "org/bouncycastle/Foo"} {
		if _, ok := JavaClass(c); ok {
			t.Error(c)
		}
	}
	if !JavaLibrary("org/bouncycastle/X") || !JavaLibrary("a/org/bouncycastle/X") || JavaLibrary("com/acme/X") {
		t.Error("libraries")
	}
	as := Find1(t, "AES-128-GCM").Asset(model.Evidence{Location: "x"})
	if as.ID == "" || as.Algorithm.Mode != "GCM" || len(as.Evidence) != 1 {
		t.Errorf("%+v", as)
	}
}

func Find1(t *testing.T, name string) Algorithm {
	t.Helper()
	a, ok := Find(name)
	if !ok {
		t.Fatal(name)
	}
	return a
}

func TestLibrary(t *testing.T) {
	has := func(eco, group, name, version, alg string) bool {
		return slices.ContainsFunc(Library(eco, group, name, version, versions.Compare), func(a Algorithm) bool { return a.Name == alg })
	}
	if !has("maven", "org.bouncycastle", "bcprov-jdk18on", "1.79", "ML-KEM-768") || !has("maven", "org.bouncycastle", "bcprov-jdk18on", "1.79", "AES") {
		t.Error("1.79")
	}
	for _, v := range []string{"1.78.1", ""} {
		if has("maven", "org.bouncycastle", "bcprov-jdk18on", v, "ML-KEM-768") || !has("maven", "org.bouncycastle", "bcprov-jdk18on", v, "AES") {
			t.Errorf("version %q", v)
		}
	}
	if has("pypi", "", "cryptography", "not a version", "ML-KEM-768") || !has("pypi", "", "cryptography", "49.0.0", "ML-KEM-768") {
		t.Error("cryptography")
	}
	if Library("npm", "", "left-pad", "1.0.0", versions.Compare) != nil {
		t.Error("not a library of cryptography")
	}
	for _, c := range []struct {
		eco, group, name, before, since string
	}{{"nuget", "", "BouncyCastle.Cryptography", "2.4.0", "2.5.0"}, {"cargo", "", "aws-lc-rs", "1.12.6", "1.13.0"}, {"conan", "", "openssl", "3.4.1", "3.5.0"}, {"vcpkg", "", "botan", "3.5.0", "3.6.0"}} {
		if has(c.eco, c.group, c.name, c.before, "ML-KEM-768") || !has(c.eco, c.group, c.name, c.since, "ML-KEM-768") {
			t.Errorf("%s: ML-KEM must start at %s", c.name, c.since)
		}
	}
	if !has("composer", "phpseclib", "phpseclib", "v3.0.18", "Ed25519") || has("composer", "phpseclib", "phpseclib", "2.0.47", "Ed25519") || !has("gem", "", "rbnacl", "7.1.1", "Ed25519") {
		t.Error("phpseclib and rbnacl")
	}
	if !has("npm", "", "@noble/post-quantum", "0.4.0", "ML-DSA-65") {
		t.Error("npm scope")
	}
}

func TestAPI(t *testing.T) {
	for _, c := range []struct{ kind, name, want string }{
		{APIHash, "sha256", "SHA-256"}, {APIHash, "RSA-SHA1", "SHA-1"}, {APIHash, "sha512-256", "SHA-512/256"}, {APIHash, "rmd", "RIPEMD-160"}, {APIHash, "shake128", "SHAKE128"},
		{APIHash, "aes-128-cbc", ""}, {APIHash, "hmac-md5", ""}, {APIHash, "", ""}, {APIMAC, "shake128", ""},
		{APIMAC, "sha1", "HMAC-SHA-1"}, {APIMAC, "hmac-sha2-256", "HMAC-SHA-256"}, {APIPBKDF2, "sha512", "PBKDF2-HMAC-SHA-512"}, {APIHKDF, "sha256", "HKDF-SHA-256"},
		{APICipher, "aes-256-gcm", "AES-256-GCM"}, {APICipher, "id-aes128-GCM", "AES-128-GCM"}, {APICipher, "bf-cbc", "Blowfish-CBC"}, {APICipher, "des-ede3-cbc", "3DES-CBC"}, {APICipher, "rijndael-128-cbc", "AES-CBC"}, {APICipher, "chacha20-poly1305", "ChaCha20-Poly1305"},
		{APICipher, "sha256", ""}, {APICipher, "description", ""}, {APICipher, "aes-", ""},
		{APICurve, "prime256v1", "EC-P-256"}, {APIECDH, "secp384r1", "ECDH-P-384"}, {APICurve, "plane", ""},
		{APIJWA, "PS256", "RSA-PSS-SHA-256"}, {APIJWA, "none", ""}, {APISignature, "ES256", "ECDSA-P-256-SHA-256"}, {APISignature, "RSA-SHA256", "RSA-PKCS1-1.5-SHA-256"}, {APISignature, "sha256", "SHA-256"},
		{APIWeb, "RSASSA-PKCS1-v1_5", "RSA-PKCS1-1.5"}, {APIWeb, "RSAES-PKCS1-v1_5", "RSA-PKCS1-1.5"}, {APIWeb, "AES-GCM", "AES-GCM"},
		{APIKey, "rsa", "RSA"}, {APIKey, "ML-KEM-768", "ML-KEM-768"}, {APIKey, "rsa-sha2-256", "RSA"}, {APIKey, "sha256", ""}, {APIKey, "ecc", "EC"}, {APIJWA, "es256", "ECDSA-P-256-SHA-256"},
		{APISodium, "crypto_secretbox_open_easy", "XSalsa20-Poly1305"}, {APISodium, "sodium_crypto_box_seal", "X25519"}, {APISodium, "crypto_auth_hmacsha512256_keygen", "HMAC-SHA-512"}, {APISodium, "crypto_auth_hmacsha256", "HMAC-SHA-256"},
		{APISodium, "crypto_scalarmult_base", "X25519"}, {APISodium, "crypto_scalarmult_ristretto255_base", "ristretto255"}, {APISodium, "crypto_scalarmult_ed25519", ""}, {APISodium, "crypto_sign_ed25519", "Ed25519"}, {APISodium, "crypto_xof_turboshake128", "TurboSHAKE128"}, {APISodium, "crypto_kdf_hkdf_sha256_expand", "HKDF-SHA-256"}, {APISodium, "crypto_box_SEEDBYTES", ""}, {APISodium, "crypto_boxes", ""}, {APISodium, "crypto_stream_xchacha20_xor", "XChaCha20"}, {APISodium, "crypto_aead_aegis256_encrypt", "AEGIS-256"},
		{APIPKCS11, "CKM_AES_GCM", "AES-GCM"}, {APIPKCS11, "CKM_AES_KEY_WRAP", "AES-KW"}, {APIPKCS11, "DES3_CBC_PAD", "3DES-CBC"}, {APIPKCS11, "SHA_1_HMAC", "HMAC-SHA-1"}, {APIPKCS11, "CKM_SHA384_RSA_PKCS_PSS", "RSA-PSS-SHA-384"},
		{APIPKCS11, "CKM_ECDSA", "ECDSA"}, {APIPKCS11, "CKM_EC_KEY_PAIR_GEN", "EC"}, {APIPKCS11, "ML_KEM", "ML-KEM"}, {APIPKCS11, "GENERIC_SECRET_KEY_GEN", ""}, {APIPKCS11, "SHA3_256", "SHA3-256"},
		{APIXML, "http://www.w3.org/2001/04/xmlenc#aes256-cbc", "AES-256-CBC"}, {APIXML, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "RSA-OAEP"}, {APIXML, "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1", "RSA-PSS-SHA3-256"},
		{APIXML, "http://www.w3.org/2000/09/xmldsig#enveloped-signature", ""}, {APIXML, "http://example.com/#sha1", ""}, {APIXML, "ECDSA-SHA256", "ECDSA-SHA-256"},
		{APIPassword, "bcrypt_sha256", "bcrypt"}, {APIPassword, "django_pbkdf2_sha256", "PBKDF2-HMAC-SHA-256"}, {APIPassword, "pbkdf2:sha1:1000", "PBKDF2-HMAC-SHA-1"}, {APIPassword, "scrypt:32768:8:1", "scrypt"}, {APIPassword, "md5_crypt", "MD5"}, {APIPassword, "plaintext", ""},
		{APISSH, "ssh-ed25519", "Ed25519"}, {APISSH, "x", ""}, {APIRSAScheme, "pss-sha512", "RSA-PSS-SHA-512"}, {APIRSAScheme, "pkcs1", "RSA-PKCS1-1.5"},
		// OpenSSL has more than one way to write a mode.
		{APICipher, "aes-256-cfb128", "AES-256-CFB128"}, {APICipher, "des-ede3-cfb64", "3DES-CFB"}, {APICipher, "aes-128-wrap", "AES-128-KW"}, {APICipher, "aes-256-wrap-pad", "AES-256-KWP"}, {APICipher, "aes-128-cbc-hmac-sha256", "AES-128-CBC"},
		{APICipher, "rc4-hmac-md5", "RC4"}, {APICipher, "rc2-40-cbc", "RC2-CBC"}, {APICipher, "aes-256-siv-gcm", "AES-256-GCM-SIV"}, {APICipher, "camellia-128-ofb128", "CAMELLIA-128-OFB"}, {APICipher, "kuznyechik-ctr-acpkm", "Kuznyechik-CTR"},
		{APIPKCS11, "CKM_DES2_CBC", "3DES-CBC"}, {APIPKCS11, "CKK_CHACHA20", "ChaCha20"}, {APIPKCS11, "CKM_CHACHA20_POLY1305", "ChaCha20-Poly1305"}, {APIPKCS11, "CKM_EC_MONTGOMERY_KEY_PAIR_GEN", "X25519"}, {APIPKCS11, "CKM_HASH_ML_DSA_SHA512", "ML-DSA"}, {APIPKCS11, "CKM_TLS12_KDF", "TLS-PRF"}, {APIPKCS11, "CKM_XOR_BASE_AND_DATA", ""},
		{APIBotan, "AES-256/GCM", "AES-256-GCM"}, {APIBotan, "AES-128/CBC/PKCS7", "AES-128-CBC"}, {APIBotan, "CTR-BE(AES-256)", "AES-256-CTR"}, {APIBotan, "HMAC(SHA-256)", "HMAC-SHA-256"}, {APIBotan, "PBKDF2(HMAC(SHA-512))", "PBKDF2-HMAC-SHA-512"}, {APIBotan, "SHA-3(384)", "SHA3-384"},
		{APIBotan, "BLAKE2b(256)", "BLAKE2b"}, {APIBotan, "PSS(SHA-256,MGF1,32)", "RSA-PSS-SHA-256"}, {APIBotan, "EMSA3(SHA-1)", "RSA-PKCS1-1.5-SHA-1"}, {APIBotan, "OAEP(SHA-256)", "RSA-OAEP-SHA-256"}, {APIBotan, "Raw", ""}, {APIBotan, "HMAC(Banana)", ""},
		{APIAny, "AES", "AES"}, {APIAny, "ML-DSA-65", "ML-DSA-65"}, {"other", "AES", ""},
	} {
		if a, ok := API(c.kind, c.name); a.Name != c.want || ok != (c.want != "") {
			t.Errorf("%s %q: %q, want %q", c.kind, c.name, a.Name, c.want)
		}
	}
	for name := range jwa {
		if _, ok := API(APIJWA, name); !ok {
			t.Errorf("%s is not known", name)
		}
	}
}

func TestLibraryNames(t *testing.T) {
	if a, ok := BouncyCastle("AesEngine"); !ok || a.Name != "AES" {
		t.Errorf("%+v", a)
	}
	for _, n := range []string{"hmac", "Engine", ""} {
		if a, ok := BouncyCastle(n); ok {
			t.Errorf("%s: %+v", n, a)
		}
	}
	names := func(as []Algorithm) string {
		var out []string
		for _, a := range as {
			out = append(out, a.Name)
		}
		return strings.Join(out, " ")
	}
	for name, want := range map[string]string{
		"AES256_GCM": "AES-256-GCM", "AES128_EAX_RAW": "AES-128-EAX", "AES256_GCM_SIV": "AES-256-GCM-SIV", "AES128_CTR_HMAC_SHA256": "AES-128-CTR HMAC-SHA-256", "CHACHA20_POLY1305": "ChaCha20-Poly1305",
		"AES256_SIV": "AES-SIV", "HMAC_SHA512_256BITTAG": "HMAC-SHA-512", "AES_CMAC": "AES-CMAC", "ECDSA_P384": "ECDSA-P-384", "ED25519WithRawOutput": "Ed25519",
		"RSA_SSA_PKCS1_3072_SHA256_F4": "RSA-PKCS1-1.5-SHA-256", "RSA_SSA_PSS_4096_SHA512_SHA512_64_F4": "RSA-PSS-SHA-512", "ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM": "ECDH-P-256",
		"DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM": "X25519", "DHKEM_P384_HKDF_SHA384": "ECDH-P-384", "OTHER": "",
	} {
		if got := names(Java("KeyTemplates", name)); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	for _, c := range [][3]string{
		{"SecretKeyFactory", "PBKDF2With", "PBKDF2"}, {"Mac", "Hmac", "HMAC"}, {"Cipher", "AES/", "AES"}, {"Cipher", "/CBC/", ""}, {"Signature", "SHAwithRSA", "RSA-PKCS1-1.5"},
		{"Signature", "withECDSA", "ECDSA"}, {"Signature", "withRSAandMGF1", "RSA-PSS"}, {"MessageDigest", "SHA-", ""}, {"Mac", "x", ""},
	} {
		if got := names(JavaPart(c[0], c[1])); got != c[2] {
			t.Errorf("%s %s: %q, want %q", c[0], c[1], got, c[2])
		}
	}
	if a := Unresolved("Cipher", model.Evidence{Location: "x"}); a.Name != "Cipher chosen at run time" || a.Properties["chark:crypto:unresolved"] != "true" || a.Evidence[0].Location != "x" {
		t.Errorf("%+v", a)
	}
}

// A package cannot be both a library and one that has no algorithms, nor be there twice with the
// same algorithms.
func TestLibrariesOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range libs.Libraries {
		for _, name := range l.Packages {
			for _, o := range libs.Others {
				if o.has(l.Ecosystem, strings.TrimSuffix(name, "*")) || !strings.HasSuffix(name, "*") && o.has(l.Ecosystem, name) {
					t.Errorf("%s %s is also among the others", l.Ecosystem, name)
				}
			}
		}
	}
	for _, o := range libs.Others {
		for _, name := range o.Packages {
			if k := o.Ecosystem + " " + name; seen[k] {
				t.Errorf("others: %s is there twice", k)
			} else {
				seen[k] = true
			}
			if !strings.HasSuffix(name, "*") && Offers(o.Ecosystem, "", name) != nil {
				t.Errorf("others: %s %s is a library", o.Ecosystem, name)
			}
		}
	}
}

// Every library that JavaAPI knows has its packages.
func TestJavaPackages(t *testing.T) {
	platform := []string{"xml/crypto/dsig", "android/security/keystore", "openquantumsafe"} // of the JDK and of Android, and liboqs-java, which is in no registry
	known := Imports("maven")
	for _, l := range javaLibs {
		for _, j := range l {
			if !slices.Contains(known, j.root) && !slices.Contains(platform, j.root) {
				t.Errorf("libraries.yaml: no maven package with imports: [%s]", j.root)
			}
		}
	}
	for _, name := range known {
		if name == "google/crypto/tink" { // its templates are read by Tink
			continue
		}
		if first, _, _ := strings.Cut(name, "/"); !slices.ContainsFunc(javaLibs[first], func(j javaLib) bool { return j.root == name }) {
			t.Errorf("libraries.yaml: java.yaml does not have %s", name)
		}
	}
}

func TestOfferIn(t *testing.T) {
	offers := func(ecosystem, name, version, alg string) bool {
		return slices.ContainsFunc(Library(ecosystem, "", name, version, versions.Compare), func(a Algorithm) bool { return a.Name == alg })
	}
	for _, c := range []struct {
		ecosystem, name, version, alg string
		want                          bool
	}{
		{"rpm", "openssl-libs", "1:3.2.2-6.el9", "ML-KEM-768", false}, // the epoch is not the version
		{"rpm", "openssl-libs", "1:3.5.9-1.el9_9", "ML-KEM-768", true},
		{"rpm", "openssl-libs", "1:3.2.2-6.el9", "SHA-3", true},
		{"deb", "libnss3", "2:3.87.1-1+deb12u2", "ML-KEM-768", false},
		{"deb", "libnss3", "2:3.110-1+deb13u5", "ML-KEM-768", true},
		{"deb", "libssl3t64", "3.5.4-1~deb13u1", "ML-DSA-65", true},
		{"deb", "libssl3", "3.0.17-1~deb12u2", "ML-DSA-65", false},
		{"deb", "libssl3", "", "ML-DSA-65", false},
		{"deb", "libssl3", "", "AES", true},
		{"apk", "libcrypto3", "3.5.10-r0", "SLH-DSA", true},
		{"apk", "libcrypto3", "3.3.2-r0", "SLH-DSA", false},
		{"rpm", "libgcrypt", "1.10.0-13.el9_8", "Argon2", true},
		{"npm", "jose", "5.9.6", "ML-DSA-65", false},
		{"npm", "jose", "6.1.0", "ML-DSA-65", true},
	} {
		if got := offers(c.ecosystem, c.name, c.version, c.alg); got != c.want {
			t.Errorf("%s %s %s: %s %v", c.ecosystem, c.name, c.version, c.alg, got)
		}
	}
}

func TestKnownPackage(t *testing.T) {
	for name, want := range map[string]bool{
		"maven org.bouncycastle/bcprov-jdk18on": true, "maven org.bouncycastle/bcpkix-jdk18on": true, "maven org.example/jwt": false,
		"npm express-jwt": true, "npm @types/jsonwebtoken": true, "npm my-crypto": false,
		"golang github.com/golang-jwt/jwt/v5": true, "golang github.com/cloudflare/circl": true, "golang golang.org/x/crypto": true, "golang github.com/dgrijalva/jwt-go": true, "golang github.com/go-webauthn/x": true,
		"golang github.com/example/jwt": false, "golang github.com/golang": false,
	} {
		ecosystem, name, _ := strings.Cut(name, " ")
		group, last, ok := strings.Cut(name, "/")
		if !ok || ecosystem != "maven" {
			group, last = "", name
		}
		if got := KnownPackage(ecosystem, group, last); got != want {
			t.Errorf("%s %s: %v", ecosystem, name, got)
		}
	}
}
