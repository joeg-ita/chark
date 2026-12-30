package sourcecode

import "testing"

// The evidence says what is called, with the package if the code names it.
func TestCalledAPI(t *testing.T) {
	for _, c := range []struct{ file, src, asset, want string }{
		{"a.py", "import jwt as j\nj.encode({}, k, algorithm='RS256')", "RSA-PKCS1-1.5-SHA-256", "jwt.encode"},
		{"a.py", "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)", "AES-GCM", "Crypto.Cipher.AES.new"},
		{"a.ts", "import forge from 'node-forge';\nforge.md.md5.create();", "MD5", "node-forge.md.md5.create"},
		{"a.js", "const c = require('crypto-js');\nconst x = c.MD5('a');", "MD5", "crypto-js.MD5"},
		{"a.go", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nvar m = jwt.SigningMethodRS256", "RSA-PKCS1-1.5-SHA-256", "github.com/golang-jwt/jwt/v5.SigningMethodRS256"},
		{"A.java", "import org.mindrot.jbcrypt.BCrypt;\nclass A { void f() { BCrypt.hashpw(a, b); } }", "bcrypt", "org.mindrot.jbcrypt.BCrypt.hashpw"},
		{"A.java", "import org.bouncycastle.crypto.engines.AESEngine;\nclass A { Object o = new AESEngine(); }", "AES", "org.bouncycastle.crypto.engines.AESEngine"},
		// Only a name, that nothing says who reads.
		{"A.java", "class A { String s = \"SHA256withRSA\"; }", "RSA-PKCS1-1.5-SHA-256", ""},
		{"a.c", "int f(void) { const EVP_CIPHER *t[] = {EVP_aes_128_gcm()}; return 0; }", "AES-128-GCM", "EVP_aes_128_gcm"},
	} {
		found := false
		for _, a := range detect(t, c.file, c.src).CryptoAssets {
			if a.Name != c.asset {
				continue
			}
			found = true
			if got := a.Evidence[0].API; got != c.want {
				t.Errorf("%s in %s: %q, want %q", c.asset, c.file, got, c.want)
			}
		}
		if !found {
			t.Errorf("no %s in %s: %q", c.asset, c.file, c.src)
		}
	}
}
