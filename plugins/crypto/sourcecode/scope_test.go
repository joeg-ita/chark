package sourcecode

import (
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func TestPadding(t *testing.T) {
	check(t, "a.php", `<?php
openssl_public_encrypt($a, $b, $key); // want: RSA-PKCS1-1.5
openssl_public_encrypt($a, $b, $key, OPENSSL_PKCS1_PADDING); // want: RSA-PKCS1-1.5
openssl_public_encrypt($a, $b, $key, OPENSSL_PKCS1_OAEP_PADDING); // want: RSA-OAEP
openssl_private_decrypt($a, $b, $key, \OPENSSL_PKCS1_OAEP_PADDING); // want: RSA-OAEP
openssl_private_decrypt($a, $b, $key, OPENSSL_NO_PADDING); // want: RSA
openssl_private_decrypt($a, $b, $key, $this->unknown()); // want: RSA
function f($data, $padding = OPENSSL_PKCS1_OAEP_PADDING) {
    openssl_public_encrypt($data, $out, key(), $padding); // want: RSA-OAEP
}
function g($padding = OPENSSL_PKCS1_PADDING) { return $padding; }
`)
}

// The same name in another function is another variable.
func TestScopes(t *testing.T) {
	check(t, "a.php", `<?php
function f($algo = 'md5') { return $algo; } // want: MD5
function g($algo) {
    return hash($algo, 'x'); // want: MessageDigest chosen at run time
}
function h() {
    $algo = 'sha256';
    return hash($algo, 'x'); // want: SHA-256
}
`)
	check(t, "a.py", `import hashlib
NAME = "sha512"
def f(algo="md5"):
    return algo
def g():
    algo = "sha256"
    if algo:
        return hashlib.new(algo) # want: SHA-256
    return hashlib.new(NAME) # want: SHA-512
class A:
    def __init__(self):
        self.algo = "sha384"
    def run(self):
        return hashlib.new(self.algo) # want: SHA-384
`)
	check(t, "a.js", `const crypto = require("crypto");
const outside = "sha512";
function f(algo = "md5") { return algo; }
const g = (x) => { const algo = "sha256"; return () => { return crypto.createHash(algo); }; }; // want: SHA-256
function h() { return crypto.createHash(outside); } // want: SHA-512
`)
	check(t, "a.ts", `import * as crypto from "crypto";
abstract class A { abstract hash(v: string, algorithm: "sha1" | "md5"): string; }
class B {
  constructor(private kind = "sha384") {}
  hmac(v: string, algorithm: "sha256" | "sha512"): string {
    return crypto.createHash(algorithm); // want: SHA-256, SHA-512
  }
  hash(v: string, algorithm: "sha1" | "md5"): string { return v; }
  other(): string { return crypto.createHash(this.kind); } // want: SHA-384
}
`)
	check(t, "a.rb", `class A
  def initialize
    @algo = "SHA384"
    other = "MD5"
  end
  def run(name)
    other = "SHA256"
    OpenSSL::Digest.new(other) # want: SHA-256
    OpenSSL::Digest.new(@algo) # want: SHA-384
  end
end
`)
	check(t, "a.go", `package a
import ("crypto/rsa"; "crypto/rand")
func f() { bits := 1024; use(bits) }
func g() any {
	bits := 3072
	key, _ := rsa.GenerateKey(rand.Reader, bits) // want: RSA-3072
	return key
}
`)
}

func TestNamesOfC(t *testing.T) {
	check(t, "a.cpp", `#if defined(TLS1_3_VERSION) && \
	defined(TLS1_2_VERSION)
#endif
#ifdef EVP_PKEY_ED25519
int max = TLS1_3_VERSION; // want: TLS 1.3
#endif
enum class Fragment { SHA256, HMAC, RIPEMD160 };
BENCHMARK(SHA1);
void f() {
	SHA1(data, n, out); // want: SHA-1
	if (x == Fragment::SHA256) HMAC(a, b); // want: HMAC
}
`)
	table := "struct x all[] = {\n" + strings.Repeat("  {\"a\", CALG_MD5, 0},\n", 20) + "};\nint one = CALG_MD5;\n"
	in, out := 0, 0
	for _, a := range detect(t, "a.c", table).CryptoAssets {
		for _, e := range a.Evidence {
			if strings.HasSuffix(e.Context, ", in a table") {
				in++
			} else {
				out++
			}
		}
	}
	if in != 20 || out != 1 {
		t.Errorf("%d in the table, %d out of it", in, out)
	}
}

// A file made by a compiler has thousands of brackets that contain each other.
func TestLargeFile(t *testing.T) {
	src := "(function(){" + strings.Repeat("var a=[{b:function(c){return d(e,[1,{f:(g)}])}}];", 10_000) + "})()"
	start := time.Now()
	detect(t, "a.js", src)
	if d := time.Since(start); d > 20*time.Second { // a second, without the race detector
		t.Errorf("%d bytes in %s", len(src), d)
	}
	if _, err := Factory(map[string]any{"max_size": 0}, nil); err == nil {
		t.Error("max_size 0 accepted")
	}
	p, err := Factory(map[string]any{"max_size": 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.(detector).Detect(t.Context(), plugintest.NewInput("a.js", []byte(src), nil)); err == nil || !strings.Contains(err.Error(), "over the limit") {
		t.Errorf("%v", err)
	}
}
