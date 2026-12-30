package kb

import (
	"slices"
	"testing"
)

func TestCalled(t *testing.T) {
	for _, c := range []struct {
		ecosystem, api, group, name string
		want                        bool
	}{
		{"pypi", "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key", "", "cryptography", true},
		{"pypi", "jwt.encode", "", "pyjwt", true},
		{"pypi", "jwt.encode", "", "cryptography", false},
		{"pypi", "jwtools.encode", "", "pyjwt", false}, // only a part of a word
		{"pypi", "hashlib.sha256", "", "cryptography", false},
		// Packages that have nothing to do with each other, together because of what they offer.
		{"pypi", "Crypto.Cipher.AES.new", "", "pycryptodome", true},
		{"pypi", "Crypto.Cipher.AES.new", "", "pycryptodomex", false},
		{"pypi", "google.cloud.kms.X", "", "azure-keyvault-keys", false},
		{"pypi", "OpenSSL.crypto.PKey", "", "acme", false},
		{"npm", "@noble/hashes/sha2.sha256", "", "@noble/hashes", true},
		{"npm", "node-forge.pki.rsa.generateKeyPair", "", "node-forge", true},
		{"npm", "crypto.createHash", "", "crypto-js", false},
		// The import of Java is not the beginning of the name.
		{"maven", "org.mindrot.jbcrypt.BCrypt.hashpw", "org.mindrot", "jbcrypt", true},
		{"maven", "org.mindrot.jbcrypt.BCrypt.hashpw", "at.favre.lib", "bcrypt", false},
		{"maven", "org.bouncycastle.crypto.signers.RSADigestSigner", "org.bouncycastle", "bcprov-jdk18on", true},
		{"maven", "javax.crypto.Cipher.getInstance", "org.bouncycastle", "bcprov-jdk18on", false},
		{"maven", "com.google.crypto.tink.KeyTemplates.get", "com.google.crypto.tink", "tink", true},
		{"cargo", "sha1::Sha1", "", "sha1", true},
		{"swift", "CryptoSwift.AES", "", "github.com/krzyzanowskim/cryptoswift", true},
		{"cocoapods", "CryptoSwift.AES", "", "CryptoSwift", false},
	} {
		got := false
		if k := Called(c.ecosystem, c.api); k != nil {
			got = k.Has(c.group, c.name)
		}
		if got != c.want {
			t.Errorf("%s %s is of %s: %v", c.ecosystem, c.api, c.name, got)
		}
	}
}

// The owners written by hand are packages of the library, of one of its imports.
func TestOwners(t *testing.T) {
	n := 0
	check := func(p packages) {
		for i, names := range p.Owners {
			n++
			if !slices.Contains(p.Imports, i) || len(names) == 0 {
				t.Errorf("%s: the owners of %s, which is not an import", p.Ecosystem, i)
			}
			for _, name := range names {
				if !slices.Contains(p.Packages, name) && !p.has(p.Ecosystem, name) && name != "com.goterl/lazysodium-*" {
					t.Errorf("%s: %s is not a package of the library", p.Ecosystem, name)
				}
			}
		}
	}
	for _, l := range libs.Libraries {
		check(l.packages)
	}
	for _, o := range libs.Others {
		check(o.packages)
	}
	if n == 0 {
		t.Error("no owners")
	}
}
