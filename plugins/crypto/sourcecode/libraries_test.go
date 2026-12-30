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
		"MLDsa*", "MLKem*", "RC2*", "Rfc2898DeriveBytes", "Rijndael*", "RSA*", "SecurityProtocolType", "SHA*", "Shake*", "SlhDsa*", "SslProtocols", "TripleDES*",
		"CompositeMLDsa*", "Kmac*", "Oid", "SP800108HmacCounterKdf", "Crypto"},
	srclang.Ruby:   {"GPGME", "has_secure_password"},                                                                                     // of the system, and of Rails with bcrypt
	srclang.Swift:  {"CryptoKit", "md5", "sha*", "tls*", "ssl*", "DTLS*", "TLS*", "rsa*", "insecurePKCS1*", "ecdsa*", "ecies*", "ecdh*"}, // and Security and Network
	srclang.Dart:   {"dart:io*"},
	srclang.Elixir: {":crypto", ":erlang", ":public_key", "tls*", "ssl*", "TLS*"},
	srclang.PHP:    {"hash*", "md5*", "sha1*", "openssl_*", "OPENSSL_*", "password_*", "PASSWORD_*", "mcrypt_*", "MCRYPT_*", "sodium_*", "SODIUM_*", "crypt", "CRYPT_*", "STREAM_*", "CURL_SSLVERSION_*"},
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
		"AgreementUtilities": "Org.BouncyCastle", "GeneratorUtilities": "Org.BouncyCastle", "WrapperUtilities": "Org.BouncyCastle", "Asn1SignatureFactory": "Org.BouncyCastle",
		"CustomNamedCurves": "Org.BouncyCastle", "ECNamedCurveTable": "Org.BouncyCastle", "NistNamedCurves": "Org.BouncyCastle", "SecNamedCurves": "Org.BouncyCastle",
		"Argon2": "Isopoh.Cryptography.Argon2", "ScryptEncoder": "Scrypt", "Totp": "OtpNet", "Hotp": "OtpNet", "OtpHashMode": "OtpNet",
		"Blake2b": "Blake2Fast", "Blake2s": "Blake2Fast", "Hasher": "Blake3", "Secp256k1": "Secp256k1Net", "VapidHelper": "WebPush", "WebPushClient": "WebPush",
		"AddDataProtection": "Microsoft.AspNetCore.DataProtection", "PasswordHasher": "Microsoft.AspNetCore.Identity",
		"CreateRsaKey": "Azure.Security.KeyVault.Keys", "CreateEcKey": "Azure.Security.KeyVault.Keys", "SigningAlgorithmSpec": "Amazon.KeyManagementService",
		"CryptoKeyVersionAlgorithm": "Google.Cloud.Kms", "using nsec": "NSec", "using sodium": "Sodium", "using geralt": "Geralt", "using nacl": "NaCl.Core",
		"using identityserver4": "IdentityServer4", "using duende": "Duende.IdentityServer", "using renci": "Renci.SshNet", "using chaos": "Chaos.NaCl", "using jose": "Jose", "using jwt": "JWT", "using certes": "Certes", "using mimekit": "MimeKit", "using liboqs": "LibOQS.NET", "CK[MK]": "Net.Pkcs11Interop",
		`COSE\.Algorithm`: "Fido2NetLib",
	},
	srclang.Ruby: {
		"has_encrypted": "Lockbox", "lockbox_encrypts": "Lockbox", "blind_index": "BlindIndex", "encrypt_with_public_key": "Strongbox",
		"attr_encrypted": "Encryptor", "WebAuthn": "COSE", "encrypts": "ActiveRecord", "has_secure_password": "BCrypt", "cookies": "ActiveSupport", "Rails": "ActiveSupport",
	},
	srclang.Swift: {
		"secretBox": "Sodium", "box": "Sodium", "sign": "Sodium", "genericHash": "Sodium", "pwHash": "Sodium", "keyExchange": "Sodium", "keyDerivation": "Sodium",
		"shortHash": "Sodium", "secretStream": "Sodium", "aead": "Sodium", "import jwt": "JWTKit",
		"_rsa": "_CryptoExtras", "import swiftkyber": "SwiftKyber", "import swiftdilithium": "SwiftDilithium",
	},
	srclang.Rust: {
		"MessageDigest": "openssl", "Cipher": "openssl", "Nid": "openssl", "Md": "openssl", "SslVersion": "openssl", "PKey": "openssl", "Id": "openssl",
		"cipher_suite": "rustls", "CipherSuite": "rustls", "kx_group": "rustls", "NamedGroup": "rustls", "ProtocolVersion": "rustls", "SignatureScheme": "rustls",
		"Algorithm": "ssh_key", "EcdsaCurve": "ssh_key", "HashAlgorithm": "pgp", "SymmetricAlgorithm": "sequoia_openpgp", "SymmetricKeyAlgorithm": "pgp",
		"PublicKeyAlgorithm": "pgp", "MechanismType": "cryptoki", "Mechanism": "cryptoki", "Noise": "snow",
	},
}

// The libraries that the rules name have their package among those of kb, so that a project that
// has them says so also where no source is read.
func TestLibraries(t *testing.T) {
	// Go is not here: its libraries are the paths of go.yaml, and Java is in kb.
	ecosystems := map[string]string{srclang.Python: "pypi", srclang.JavaScript: "npm", srclang.CSharp: "nuget", srclang.Rust: "cargo", srclang.Ruby: "gem", srclang.PHP: "composer", srclang.Swift: "swift", srclang.Dart: "pub", srclang.Elixir: "hex"}
	for lang, ecosystem := range ecosystems {
		rs := catalog[lang]
		known := kb.Imports(ecosystem)
		used := map[string]bool{}
		for class, library := range classes[lang] {
			if !slices.Contains(known, library) {
				t.Errorf("libraries.yaml: %s: no %s package with the import %s, of %s", lang, ecosystem, library, class)
			}
		}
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
			known := known
			for class, library := range classes[lang] { // by its class, or by what the file has
				if strings.Contains(p.Match, class) || strings.Contains(strings.Join(p.Of, " "), class) {
					used[library], known = true, append(slices.Clip(known), leads(p.Match)...)
				}
			}
			for _, name := range leads(p.Match) {
				in := slices.ContainsFunc(platform[lang], func(l string) bool {
					l, any := strings.CutSuffix(l, "*")
					return name == l || any && strings.HasPrefix(name, l)
				})
				for _, l := range known {
					if start, _, any := strings.Cut(name, "["); name == l || strings.HasPrefix(name, l+"/") || strings.HasPrefix(name, l+".") || any && strings.HasPrefix(l, start) {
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

var lead = regexp.MustCompile(`^\^((?:/\([\w|-]+\)|[\w@:/-]|\\\.\w|\(\?:(?:[\w@/|-]|\[\\w-\]\+)+\))+)`)

// leads returns the libraries that a pattern begins with, none if it is not about one library.
func leads(pattern string) []string {
	m := lead.FindStringSubmatch(pattern)
	if m == nil || strings.Trim(m[1], "_") == "" {
		return nil
	}
	out := []string{""}
	for _, part := range strings.SplitAfter(strings.NewReplacer(`\.`, ".", "(?:", "\x00", "(", "\x00", ")", "\x00").Replace(m[1]), "\x00") {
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
