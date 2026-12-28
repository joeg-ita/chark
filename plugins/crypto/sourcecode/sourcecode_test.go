package sourcecode

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func detect(t *testing.T, name, src string) *model.Partial {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := p.(plugin.CryptoDetector)
	in := plugintest.NewInput(name, []byte(src), nil)
	if !d.Match(in.File()) {
		t.Fatalf("%s not matched", name)
	}
	out, err := d.Detect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// check compares what is found on each line with the comment at its end, after "want:".
// A line without it must have nothing.
func check(t *testing.T, name, src string) {
	t.Helper()
	got := map[int][]string{}
	for _, a := range detect(t, name, src).CryptoAssets {
		for _, e := range a.Evidence {
			if e.Location != name || e.FoundBy != Name || e.Context == "" {
				t.Errorf("evidence: %+v", e)
			}
			got[e.Line] = append(got[e.Line], a.Name)
		}
	}
	for i, l := range strings.Split(src, "\n") {
		_, want, _ := strings.Cut(l, "want: ")
		g := got[i+1]
		slices.Sort(g)
		w := strings.Split(strings.TrimSpace(want), ", ")
		slices.Sort(w)
		if strings.Join(g, ", ") != strings.Join(w, ", ") {
			t.Errorf("%s:%d: %s\n\tgot  %s", name, i+1, l, strings.Join(g, ", "))
		}
	}
}

func TestPython(t *testing.T) {
	check(t, "app.py", `"""hashlib.md5() in a text is not a use."""
import hashlib, hmac
import ssl as tls
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM as Gcm,
    ChaCha20Poly1305,
)
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding, mlkem
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA, ECC
from . import md5
from .digests import sha1
import jwt

DIGEST = "sha384"

def md5(x): return x
def digest(data, name=None):
    # hashlib.sha1(data)
    a = hashlib.md5(data)  # want: MD5
    b = hashlib.new("sha3_256", data)  # want: SHA3-256
    c = hashlib.new(DIGEST)  # want: SHA-384
    d = hashlib.new(name="sha224")  # want: SHA-224
    e = hmac.new(key, data, hashlib.sha256)  # want: HMAC-SHA-256, SHA-256
    f = hmac.new(key, data, digestmod="sha512")  # want: HMAC-SHA-512
    g = hashlib.pbkdf2_hmac("sha256", data, salt, 1000)  # want: PBKDF2-HMAC-SHA-256
    h = md5(data), sha1(data), self.sha1()
    return hashlib.new("sha1" if name else "sha256")  # want: SHA-1, SHA-256

def encrypt(key, iv):
    Cipher(algorithms.AES(key), modes.CTR(iv))  # want: AES-CTR
    Cipher(algorithms.TripleDES(key), mode)  # want: 3DES
    Gcm(key).encrypt(iv)  # want: AES-GCM
    ChaCha20Poly1305(key)  # want: ChaCha20-Poly1305
    AES.new(key, AES.MODE_CBC, iv)  # want: AES-CBC
    des = AES  # want: AES
    createCipher(f"aes-{bits}-cbc")
    hashlib.new(f"sha3_{'256'}")  # want: SHA-3

rsa.generate_private_key(public_exponent=65537, key_size=3072)  # want: RSA-3072
rsa.generate_private_key(65537, 2048)  # want: RSA-2048
rsa.generate_private_key(65537, bits)  # want: RSA
ec.generate_private_key(ec.SECP384R1())  # want: EC, EC-P-384
key.sign(data, padding.PKCS1v15(), hashes.SHA256())  # want: RSA-PKCS1-1.5, SHA-256
mlkem.MLKEM768PrivateKey.generate()  # want: ML-KEM-768
RSA.generate(4096)  # want: RSA-4096
ECC.generate(curve="P-256")  # want: EC-P-256
jwt.encode(claims, key, algorithm="RS256")  # want: RSA-PKCS1-1.5-SHA-256
jwt.encode(claims, key)  # want: HMAC-SHA-256
jwt.decode(token, key, algorithms=["ES256", "PS384"])  # want: ECDSA-P-256-SHA-256, RSA-PSS-SHA-384
context = tls.SSLContext(tls.PROTOCOL_TLSv1_2)  # want: TLS 1.2
`)
}

func TestPartialNames(t *testing.T) {
	check(t, "a.py", `import hashlib, hmac
hashlib.new("sha{}".format(256))  # want: MessageDigest chosen at run time
hashlib.new("sha1")  # want: SHA-1
hmac.new(key, data, other)  # want: HMAC
hmac.compare_digest(a, b)
hashlib.new("sha3_%d" % n)  # want: SHA-3
`)
}

func TestRunTimeNames(t *testing.T) {
	p := detect(t, "cipher.js", "const { createCipheriv } = require('node:crypto');\nconst TABLE = { a: 'aes-128-cbc', b: 'bf-cbc', c: 'sha256', d: 'description' };\n"+
		"module.exports = (info, k, iv) => createCipheriv(info.name, k, iv);\n")
	names := map[string]string{}
	for _, a := range p.CryptoAssets {
		names[a.Name] = fmt.Sprint(a.Evidence[0].Line, " ", a.Evidence[0].Context)
	}
	if len(names) != 3 || names["Cipher chosen at run time"] != "3 crypto.createCipheriv" || !strings.HasPrefix(names["AES-128-CBC"], `2 "aes-128-cbc", near crypto.createCipheriv`) || names["Blowfish-CBC"] == "" {
		t.Errorf("%v", names)
	}
}

func TestJavaScript(t *testing.T) {
	check(t, "src/app.ts", `import * as crypto from "node:crypto";
import { createHash as h, createHmac, type Hash } from 'crypto';
import jwt from "jsonwebtoken";
import CryptoJS from 'crypto-js';
import { sha256 } from "@noble/hashes/sha2.js";
import { x25519, ed25519 as ed } from '@noble/curves/ed25519';
import bcrypt from 'bcryptjs';
import { md5 } from './md5';
const nacl = require("tweetnacl");
const forge = await import("node-forge");
const { pbkdf2Sync, scrypt: kdf = null } = require('crypto');
const { subtle } = require("crypto").webcrypto;
const bits = 256, re = /"'crypto.createHash('md5')/g;
const CURVE: string = "prime256v1";
/* h("md5") */
h("sha1").update(`+"`x ${h('sha512')} y`"+`); // want: SHA-1, SHA-512
crypto.createHash(process.env.X ? 'md5' : "sha256"); // want: MD5, SHA-256
crypto.createHash?.("sha3-256"); // want: SHA3-256
createHmac('sha256', key); // want: HMAC-SHA-256
crypto.createCipheriv("aes-256-gcm", key, iv); // want: AES-256-GCM
crypto.createCipheriv(`+"`aes-${bits}-gcm`"+`, key, iv); // want: AES-GCM
crypto.createCipheriv('aes-' + bits + '-cbc', key, iv); // want: AES-CBC
crypto.createECDH(CURVE); // want: ECDH-P-256
crypto.createSign("RSA-SHA256"); // want: RSA-PKCS1-1.5-SHA-256
crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki' } }); // want: RSA-2048
crypto.generateKeyPairSync("ec", { namedCurve: 'secp384r1' }); // want: EC-P-384
crypto.generateKeyPairSync("ed25519"); // want: Ed25519
crypto.createDiffieHellman(2048); // want: FFDH-2048
pbkdf2Sync(p, s, 1000, 32, "sha512"); // want: PBKDF2-HMAC-SHA-512
kdf(p, s, 32); // want: scrypt
jwt.sign(claims, key, { algorithm: 'ES256' }); // want: ECDSA-P-256-SHA-256
jwt.sign(claims, key); // want: HMAC-SHA-256
jwt.verify(token, key, { algorithms: ["RS256"] }); // want: RSA-PKCS1-1.5-SHA-256
CryptoJS.AES.encrypt(m, k); // want: AES
sha256(m); // want: SHA-256
x25519.getSharedSecret(a, b); // want: X25519
ed.sign(m, k); // want: Ed25519
await bcrypt.hash(p, 10); // want: bcrypt
nacl.box(m, n, a, b); // want: X25519
forge.md.md5.create(); // want: MD5
window.crypto.subtle.digest('SHA-256', data); // want: SHA-256
subtle.generateKey({ name: "RSA-OAEP", modulusLength: 4096, hash: 'SHA-256' }, true, []); // want: RSA-OAEP-4096
crypto.subtle.importKey("raw", k, { name: 'AES-CBC' }, false, []); // want: AES-CBC
md5(x); foo.createHash("md5"); this.sha256(x); createCipheriv('des'); hash.digest('hex');
crypto.randomBytes(16);
`)
	check(t, "dist/a.js", "var import_crypto = __toESM(require(\"crypto\"));\nconst c = tslib_1.__importStar(require('node:crypto')), x = f(require('x'));\n(0, import_crypto.createHash)('md5'); // want: MD5\n"+
		"import_crypto.default.createHash(\"sha1\"); // want: SHA-1\nc.createHash('sha256'); // want: SHA-256\n")
	check(t, "web.ts", "const web = typeof x !== 'u' && globalThis.crypto && globalThis.crypto.subtle;\nconst own = crypto.subtle; import { constants } from 'crypto';\n"+
		"web.sign('HMAC', k, d); // want: HMAC\nown.sign(algorithm, k, d); // want: Algorithm chosen at run time\nconst A = { name: 'ECDSA', x: 'EC' }; // want: ECDSA\nf({ padding: constants.RSA_PKCS1_PSS_PADDING }); // want: RSA-PSS\n")
	check(t, "a.mjs", "import def, { createHash } from 'crypto'\nimport './side.js'\ncreateHash('md5') // want: MD5\ndef.createHmac('md5', k) // want: HMAC-MD5\n")
}

func TestCSharp(t *testing.T) {
	check(t, "Crypto.cs", `using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Engines;
namespace Acme.Aes;
// MD5.Create()
class HMACSHA1 { }
class C {
    void K(ECDsa key, RSA rsa) { } // want: ECDSA, RSA
    char q = '"';
    string text = @"C:\"; string other = "MD5.Create()";
    byte[] A(byte[] x) => SHA256.HashData(x); // want: SHA-256
    void B() {
        using var aes = Aes.Create(); // want: AES
        using (var md5 = MD5.Create()) { } // want: MD5
        var h = new HMACSHA512(key); // want: HMAC-SHA-512
        var hmac = h; hmac.ComputeHash(x);
        using var g = new System.Security.Cryptography.AesGcm(key, 16); // want: AES-GCM
        var r = RSA.Create(3072); // want: RSA-3072
        r.SignData(x, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); // want: RSA-PSS, SHA-256
        var e = ECDsa.Create(ECCurve.NamedCurves.nistP256); // want: EC-P-256, ECDSA
        var k = new Rfc2898DeriveBytes(p, s, 1000, HashAlgorithmName.SHA1); // want: PBKDF2, SHA-1
        var c = new ChaCha7539Engine(); // want: ChaCha20
        var t = SslProtocols.Tls12 | SslProtocols.Tls13; // want: TLS 1.2, TLS 1.3
        var m = CryptoConfig.CreateFromName("SHA384"); // want: SHA-384
        var x = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // want: ML-KEM, ML-KEM-768
    }
}
`)
	src := "class A { object h = MD5.Create(); }"
	for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
		b := order.AppendUint16(nil, 0xfeff)
		for _, u := range utf16.Encode([]rune(src)) {
			b = order.AppendUint16(b, u)
		}
		if p := detect(t, "a.cs", string(b)); len(p.CryptoAssets) != 1 {
			t.Errorf("UTF-16: %+v", p.CryptoAssets)
		}
	}
}

func TestJava(t *testing.T) {
	check(t, "src/A.java", `package com.acme;
import javax.crypto.Cipher;
import org.bouncycastle.crypto.engines.AESEngine;
import com.google.crypto.tink.subtle.Ed25519Sign;
class A {
    static final String NAME = "SHA-512";
    void a(String x) throws Exception {
        Cipher.getInstance("AES/GCM/NoPadding"); // want: AES-GCM
        javax.crypto.Cipher.getInstance("DESede"); // want: 3DES-ECB-PKCS5
        MessageDigest.getInstance(NAME); // want: SHA-512
        MessageDigest.getInstance(A.NAME); // want: SHA-512
        SecretKeyFactory.getInstance("PBKDF2With" + x); // want: PBKDF2
        Signature.getInstance(x); // want: Signature chosen at run time
        SSLContext.getInstance("TLSv1.2"); // want: TLS 1.2
        KeyStore.getInstance("PKCS12");
        new AESEngine(); // want: AES
        new Ed25519Sign(key).sign(data); // want: Ed25519
        KeyTemplates.get("AES256_GCM"); // want: AES-256-GCM
        Object p = PredefinedSignatureParameters.ECDSA_P256; // want: ECDSA-P-256
        String n = x == null ? "HmacSHA256" : "SHA256withRSA";
        Mac.getInstance(n); // want: HMAC-SHA-256
        new ECGenParameterSpec("secp256r1"); // want: EC-P-256
        algorithm = SignatureAlgorithm.HS256; // want: HMAC-SHA-256
    }
}
`)
	check(t, "a.kt", "import java.security.MessageDigest\nfun md5(x: ByteArray) = MessageDigest.getInstance(\"MD5\").digest(x) // want: MD5\nval c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\") // want: AES-CBC-PKCS5\n")
	check(t, "a.scala", "object A { def h = MessageDigest.getInstance(\"SHA-1\") } // want: SHA-1\n")
}

func TestGo(t *testing.T) {
	check(t, "main.go", `package main

import (
	"crypto/aes"
	"crypto/ecdh"
	"crypto/rsa"
	sum "crypto/sha256"
	"crypto/tls"
	"example.com/md5"
	"golang.org/x/crypto/chacha20poly1305"
	"github.com/golang-jwt/jwt/v5"
)

func f() {
	aes.NewCipher(key) // want: AES
	sum.Sum256(b) // want: SHA-256
	md5.Sum(b)
	rsa.GenerateKey(rand.Reader, 4096) // want: RSA-4096
	ecdh.X25519().GenerateKey(r) // want: X25519
	chacha20poly1305.New(k) // want: ChaCha20-Poly1305
	jwt.NewWithClaims(jwt.SigningMethodHS256, c) // want: HMAC-SHA-256
	c := &tls.Config{MinVersion: tls.VersionTLS12} // want: TLS 1.2
	s := `+"`aes.NewCipher(\n`"+`
}
`)
	check(t, "b.go", "package b\nimport \"crypto/md5\"\nvar x = md5.New() // want: MD5\n")
}

func TestRust(t *testing.T) {
	check(t, "main.rs", `use sha2::{Digest, Sha256, Sha512 as Big};
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
use ring::{digest, signature::{self, KeyPair}};
use ed25519_dalek::*;
fn f<'a>(x: &'a str) -> char {
    let h = Sha256::new(); // want: SHA-256
    let b = Big::digest(x); // want: SHA-512
    let c = Aes256Gcm::new(&key); // want: AES-256-GCM
    let d = digest::digest(&digest::SHA384, x); // want: SHA-384
    signature::UnparsedPublicKey::new(&signature::ED25519, k); // want: Ed25519
    let s = SigningKey::generate(&mut rng); // want: Ed25519
    let k = rsa::RsaPrivateKey::new(&mut rng, 2048); // want: RSA-2048
    let t = Cipher::aes_256_cbc(); // want: AES-256-CBC
    md5::compute(x); // want: MD5
    '"'
}
#[cfg(test)]
mod tests { fn t() { md5::compute(x); } }
fn g() { md5::compute(x); } // want: MD5
`)
}

func TestRuby(t *testing.T) {
	check(t, "a.rb", `require 'openssl'
=begin
Digest::MD5.new
=end
Digest::SHA256.hexdigest('x') # want: SHA-256
OpenSSL::Digest.new('SHA1') # want: SHA-1
c = OpenSSL::Cipher.new 'aes-256-cbc' # want: AES-256-CBC
OpenSSL::HMAC.hexdigest('sha256', k, d) # want: HMAC-SHA-256
OpenSSL::PKey::RSA.new(2048) # want: RSA-2048
BCrypt::Password.create(p) # want: bcrypt
JWT.encode payload, key, 'RS256' # want: RSA-PKCS1-1.5-SHA-256
def md5(x) = x
`)
}

func TestPHP(t *testing.T) {
	check(t, "a.php", `<?php
namespace App;
use phpseclib3\Crypt\{RSA, AES as Cipher};
use Firebase\JWT\JWT;
#[Attribute]
class A {
  const ALGO = 'aes-256-gcm';
  function md5($x) { return $x; }
  function f($x, $name) {
    # md5($x)
    md5($x); // want: MD5
    $this->md5($x); self::sha1($x);
    \hash('sha256', $x); // want: SHA-256
    hash_hmac('sha1', $x, $k); // want: HMAC-SHA-1
    openssl_encrypt($x, self::ALGO, $k); // want: AES-256-GCM
    openssl_encrypt($x, "aes-$bits-cbc", $k); // want: AES-CBC
    password_hash($x, PASSWORD_BCRYPT); // want: bcrypt
    sodium_crypto_secretbox($x, $n, $k); // want: XSalsa20-Poly1305
    RSA::createKey(2048); // want: RSA-2048
    new Cipher('cbc'); // want: AES
    JWT::encode($x, $k, 'HS256'); // want: HMAC-SHA-256
    openssl_sign($x, $s, $k, OPENSSL_ALGO_SHA256); // want: SHA-256
  }
}
`)
}

func TestC(t *testing.T) {
	check(t, "a.c", `#include <openssl/evp.h>
#define MD5 3
int SHA256_Init(SHA256_CTX *c);
static void f(void) {
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, k, iv); // want: AES-256-CBC
    EVP_DigestInit(ctx, EVP_sha1()); // want: SHA-1
    EVP_CIPHER_CTX_new();
    SHA256_Init(&c); // want: SHA-256
    return MD5(d, n, out); // want: MD5
    RSA_generate_key_ex(r, 2048, e, NULL); // want: RSA-2048
    key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // want: EC-P-256
    EVP_get_cipherbyname("aes-128-ctr"); // want: AES-128-CTR
    BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, NULL, 0); // want: SHA-256
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION); // want: TLS 1.2
    crypto_secretbox_easy(c, m, n, k); // want: XSalsa20-Poly1305
    ctx->md5(x); int des = 0;
}
`)
}

func TestMatch(t *testing.T) {
	d := detector{}
	all := detector{options{Tests: true, Dependencies: true}}
	for name, want := range map[string][2]bool{
		"src/a.py": {true, true}, "a.tsx": {true, true}, "a.d.ts": {false, false}, "a.txt": {false, false}, "a.swift": {false, false},
		"tests/a.py": {false, true}, "a_test.go": {false, true}, "node_modules/x/a.js": {false, true}, "org/bouncycastle/A.java": {false, false},
	} {
		f := plugintest.NewInput(name, nil, nil).File()
		if d.Match(f) != want[0] || all.Match(f) != want[1] {
			t.Errorf("%s: %v %v", name, d.Match(f), all.Match(f))
		}
	}
	if !d.Offline() || d.Name() != Name {
		t.Error("name")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

// Code that is cut or damaged must never stop the detector.
func TestDamaged(t *testing.T) {
	src := "import {a, b as c} from 'crypto'; from x import (y as z\nuse a::{b, c::{d as e, *}}; const {q: {r}} = require('crypto');\n" +
		"c.createHash(`md5${`a${b}`}`, [1, (2)]); /re[/]x/ @\"a\"\"\" 'c' 'a \"\"\"x\"\"\" #[a] f(a, name=\"b\" + c) MODE_CBC =begin\n=end Cipher.getInstance(\"AES/\" + x)\\"
	for lang := range syntaxes {
		for n := range src {
			for _, s := range []string{src[:n], src[n:]} {
				m := &matcher{file: parse(s, lang), rules: catalog[lang], language: lang, out: &model.Partial{}, seen: map[string]bool{}, used: map[token]bool{}}
				if m.rules != nil {
					m.run()
				}
			}
		}
	}
	parse("x", "unknown")
}

func FuzzParse(f *testing.F) {
	f.Add("import crypto from 'crypto'; crypto.createHash('md5')")
	f.Fuzz(func(_ *testing.T, src string) {
		for lang, rs := range catalog {
			m := &matcher{file: parse(src, lang), rules: rs, language: lang, bouncy: rs.BouncyCastle, out: &model.Partial{}, seen: map[string]bool{}, used: map[token]bool{}}
			m.run()
		}
	})
}
