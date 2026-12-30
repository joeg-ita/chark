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
        String n = x == null ? "HmacSHA256" : "SHA256withRSA"; // want: RSA-PKCS1-1.5-SHA-256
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
	rsa.SignPKCS1v15(r, k, h, b) // want: RSA-PKCS1-1.5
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

// The libraries of C, with names that are like theirs.
func TestCLibraries(t *testing.T) {
	check(t, "openssl.c", `#include <openssl/evp.h>
static void f(void) {
    DES_ecb3_encrypt(&in, &out, &a, &b, &c, 1); // want: 3DES-ECB
    DES_ede3_cbc_encrypt(in, out, n, &a, &b, &c, &iv, 1); // want: 3DES-CBC
    AES_cfb128_encrypt(in, out, n, &k, iv, &num, 1); // want: AES-CFB
    AES_wrap_key(&k, NULL, out, in, n); // want: AES-KW
    EVP_EncryptInit_ex(c, EVP_aes_256_wrap_pad(), NULL, k, NULL); // want: AES-256-KWP
    EVP_CipherInit(c, EVP_rc2_40_cbc(), k, iv, 1); // want: RC2-CBC
    EVP_DigestInit(c, EVP_md5_sha1()); // want: MD5, SHA-1
    EC_KEY_new_by_curve_name(NID_sect233k1); // want: EC-K-233
    EC_KEY_new_by_curve_name(nid); // want: Curve chosen at run time
    EC_POINT_mul(g, r, n, NULL, NULL, ctx); // want: EC
    EC_POINT_free(r); EC_GROUP_get_degree(g); EVP_aes_free(k);
    ECDSA_do_sign_ex(d, n, a, b, key); // want: ECDSA
    RSA_padding_add_PKCS1_OAEP(to, n, from, m, p, q); // want: RSA-OAEP
    RSA_padding_add_PKCS1_type_2(to, n, from, m); // want: RSA-PKCS1-1.5
    SSL_CTX_new(TLSv1_1_client_method()); // want: TLS 1.1
    EVP_AEAD_CTX_init(c, EVP_aead_aes_128_gcm_siv(), k, n, 0, NULL); // want: AES-128-GCM-SIV
    EVP_HPKE_CTX_setup_sender(c, e, &n, m, EVP_hpke_x25519_hkdf_sha256(), k); // want: X25519
    MLKEM768_encap(ct, ss, pub); // want: ML-KEM-768
    MLDSA65_sign(sig, key, m, n, NULL, 0); // want: ML-DSA-65
    crypto_box_easy(c, m, n, no, pk, sk); // want: X25519
    crypto_pwhash_str(out, p, n, a, b); // want: Argon2
}
`)
	check(t, "embedded.c", `#include "psa/crypto.h"
static void f(void) {
    psa_set_key_type(&a, PSA_KEY_TYPE_AES); // want: AES
    psa_set_key_algorithm(&a, PSA_ALG_GCM); // want: AES-GCM
    psa_mac_compute(k, PSA_ALG_HMAC(PSA_ALG_SHA_256), m, n, o, l, &z); // want: HMAC-SHA-256, SHA-256
    psa_sign_hash(k, PSA_ALG_ECDSA_ANY, h, n, s, m, &l); // want: ECDSA
    psa_status_t s = PSA_ALG_IS_HMAC(a) ? PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED;
    mbedtls_aes_crypt_cbc(&c, 1, n, iv, in, out); // want: AES-CBC
    mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_BP384R1); // want: EC-brainpoolP384r1
    mbedtls_md_info_from_type(MBEDTLS_MD_SHA3_256); // want: SHA3-256
    mbedtls_aes_init(&c); mbedtls_ssl_config_init(&s); MBEDTLS_MD_CAN_MD5;
    mbedtls_ssl_conf_min_tls_version(&s, MBEDTLS_SSL_VERSION_TLS1_2); // want: TLS 1.2
    wc_AesGcmEncrypt(&a, out, in, n, iv, 12, tag, 16, NULL, 0); // want: AES-GCM
    wc_InitSha3_256(&s, NULL, 0); // want: SHA3-256
    wc_MakeRsaKey(&k, 3072, WC_RSA_EXPONENT, &rng); // want: RSA-3072
    wc_RsaPSS_Sign(h, n, o, m, WC_HASH_TYPE_SHA256, g, &k, &rng); // want: RSA-PSS, SHA-256
    wc_ed25519_sign_msg(m, n, s, &l, &k); // want: Ed25519
    wc_curve25519_shared_secret(&a, &b, o, &l); // want: X25519
    wolfTLSv1_2_client_method(); // want: TLS 1.2
    wc_InitRng(&rng); wc_AesFree(&a);
    wolfSSL_EVP_aes_128_ctr(); // want: AES-128-CTR
}
`)
	check(t, "other.c", `static void f(void) {
    sha256_init(&c); aes128_set_encrypt_key(&c, k); // the names of anyone
    crypto_alloc_shash("x", 0, 0); crypto_auth_user(u); crypto_hash_walk_done(w, 0);
    gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_256_GCM, &k, &iv); // want: AES-256-GCM
    gnutls_hash_fast(GNUTLS_DIG_SHA512, p, n, o); // want: SHA-512
    gnutls_privkey_sign_data2(k, GNUTLS_SIGN_RSA_PSS_SHA256, 0, &d, &s); // want: RSA-PSS-SHA-256
    gcry_cipher_open(&h, GCRY_CIPHER_TWOFISH, GCRY_CIPHER_MODE_CTR, 0); // want: Twofish-CTR
    gcry_mac_open(&h, GCRY_MAC_HMAC_SHA256, 0, NULL); // want: HMAC-SHA-256
    gcry_kdf_derive(p, n, GCRY_KDF_SCRYPT, 0, s, m, 1, l, o); // want: scrypt
    gcry_sexp_build(&s, NULL, "(genkey (rsa (nbits 4:2048)))"); // want: RSA
    m.mechanism = CKM_AES_CBC_PAD; // want: AES-CBC
    CK_MECHANISM d = {CKM_VENDOR_DEFINED, NULL, 0};
    PK11_HashBuf(SEC_OID_SHA1, o, b, n); // want: SHA-1
    CERT_Sign(c, SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION); // want: RSA-PKCS1-1.5-SHA-256
    OQS_KEM_new(OQS_KEM_alg_ml_kem_768); // want: ML-KEM-768
    OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s); // want: SLH-DSA-SHA2-128s
    s2n_set(S2N_TLS_SIGNATURE_RSA_PSS_RSAE, S2N_TLS13); // want: RSA-PSS, TLS 1.3
    BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, k, n, b, m, o, l); // want: HMAC-SHA-256
    CryptGenKey(p, CALG_RC2, 0, &k); // want: RC2
    CCCrypt(kCCEncrypt, kCCAlgorithm3DES, kCCOptionECBMode, k, n, NULL, b, m, o, l, &z); // want: 3DES-ECB
    CCHmac(kCCHmacAlgSHA1, k, n, b, m, o); // want: HMAC-SHA-1
    g_checksum_new(G_CHECKSUM_MD5); // want: MD5
    g_compute_hmac_for_data(G_CHECKSUM_SHA256, k, n, d, m); // want: HMAC-SHA-256, SHA-256
}
`)
	check(t, "nettle.c", `#include <nettle/sha2.h>
static void f(void) {
    sha256_init(&c); // want: SHA-256
    hmac_sha512_set_key(&h, n, k); // want: HMAC-SHA-512
    gcm_aes256_set_key(&g, k); // want: AES-256-GCM
    aes128_set_encrypt_key(&c, k); // want: AES-128
    curve25519_mul(q, n, p); // want: X25519
    sha256_update(&c, n, d); buffer_init(&b); list_encrypt(x);
}
`)
	check(t, "a.cpp", `#include <cryptopp/gcm.h>
void f() {
    CryptoPP::SHA256 hash; // want: SHA-256
    GCM<AES>::Encryption e; // want: AES-GCM
    CryptoPP::CBC_Mode<CryptoPP::Serpent>::Decryption d; // want: Serpent-CBC
    PKCS5_PBKDF2_HMAC<SHA1> k; // want: PBKDF2, SHA-1
    RSASSA_PKCS1v15_SHA_Signer s(key); // want: RSA-PKCS1-1.5-SHA-1
    SecByteBlock b(16); StringSource x(s, true);
}
`)
	check(t, "b.cpp", `#include <botan/hash.h>
void f() {
    auto h = Botan::HashFunction::create("SHA-3(256)"); // want: SHA3-256
    auto c = Botan::Cipher_Mode::create("AES-128/CBC/PKCS7", Botan::Cipher_Dir::Encryption); // want: AES-128-CBC
    auto m = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-256)"); // want: HMAC-SHA-256
    auto n = Botan::KDF::create(name);
    Botan::RSA_PrivateKey key(rng, 2048); // want: RSA
    botan_cipher_init(&x, "ChaCha20Poly1305", 0); // want: ChaCha20-Poly1305
}
`)
	check(t, "qt.cpp", `void f() {
    QCryptographicHash::hash(data, QCryptographicHash::Sha3_256); // want: SHA3-256
    QCryptographicHash h(QCryptographicHash::Algorithm::Md5); // want: MD5
    config.setProtocol(QSsl::TlsV1_2); // want: TLS 1.2
    Qt::Sha1; GCM<AES> x; SHA256 y; HashFunction::create("thing"); Style::Md5;
}
`)
}

// The libraries of .NET, with names that are like theirs.
func TestCSharpLibraries(t *testing.T) {
	check(t, "Net.cs", `using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.DataProtection;
class A {
  void F() {
    var e = ECDsa.Create(ECCurve.NamedCurves.brainpoolP320r1); // want: EC-brainpoolP320r1, ECDSA
    var c = CngKey.Create(CngAlgorithm.ECDsaP384); // want: ECDSA-P-384
    var s = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s); // want: SLH-DSA, SLH-DSA-SHA2-128s
    var k = new Kmac256(key); // want: KMAC256
    var t = SecurityAlgorithms.EcdsaSha256; // want: ECDSA-P-256-SHA-256
    var u = SecurityAlgorithms.Aes256CbcHmacSha512; // want: AES-256-CBC
    var v = SecurityAlgorithms.RsaOAEP; var w = SecurityAlgorithms.None; // want: RSA-OAEP
    var x = Microsoft.IdentityModel.Tokens.SecurityAlgorithms.HmacSha512Signature; // want: HMAC-SHA-512
    signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url; // want: RSA-PKCS1-1.5-SHA-256
    signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
    r.DigestMethod = SignedXml.XmlDsigSHA1Url; // want: SHA-1
    m = new EncryptionMethod(EncryptedXml.XmlEncAES256Url); // want: AES-256-CBC
    m = new EncryptionMethod(EncryptedXml.XmlEncTripleDESKeyWrapUrl); // want: 3DES-KW
    services.AddDataProtection().SetApplicationName("x"); // want: AES-256-CBC, HMAC-SHA-256
    var o = new Configuration { EncryptionAlgorithm = EncryptionAlgorithm.AES_128_GCM }; // want: AES-128-GCM
    services.AddScoped<IPasswordHasher<User>, PasswordHasher<User>>(); // want: PBKDF2
    var y = PasswordHasher.VerifyHashedPassword(user, h, p); IPasswordHasher<User> PasswordHasher = z;
    var p = new CipherSuitesPolicy(new[] { TlsCipherSuite.TLS_AES_256_GCM_SHA384 }); // want: AES-256-GCM, HKDF-SHA-384
  }
}
`)
	check(t, "Cloud.cs", `using Amazon.KeyManagementService;
using Azure.Security.KeyVault.Keys.Cryptography;
using Google.Cloud.Kms.V1;
class A {
  void F() {
    var a = new CreateKeyRequest { KeySpec = KeySpec.ECC_NIST_P384 }; // want: EC-P-384
    var b = new SignRequest { SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PSS_SHA_256 }; // want: RSA-PSS-SHA-256
    var c = new GenerateDataKeyRequest { KeySpec = DataKeySpec.AES_256 }; // want: AES-256
    await client.SignAsync(SignatureAlgorithm.PS256, digest); // want: RSA-PSS-SHA-256
    await client.WrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, key); // want: RSA-OAEP-SHA-256
    await keys.CreateRsaKeyAsync(new CreateRsaKeyOptions("k")); // want: RSA
    var d = CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.RsaSignPkcs14096Sha512; // want: RSA-PKCS1-1.5-SHA-512
    var e = KeyUsageType.SIGN_VERIFY; var f = KeyState.Enabled;
  }
}
`)
	check(t, "Other.cs", `using NSec.Cryptography;
using Sodium;
using Jose;
using OtpNet;
using JWT.Algorithms;
using MimeKit.Cryptography;
using Blake3;
class A {
  void F() {
    var a = AeadAlgorithm.Aes256Gcm; // want: AES-256-GCM
    var b = SignatureAlgorithm.Ed25519; // want: Ed25519
    var c = MacAlgorithm.HmacSha256_128; // want: HMAC-SHA-256
    var d = PasswordBasedKeyDerivationAlgorithm.Argon2id(p); // want: Argon2
    var e = SecretBox.Create(m, n, k); // want: XSalsa20-Poly1305
    var f = PasswordHash.ScryptHashString(p); // want: scrypt
    var g = PublicKeyBox.GenerateKeyPair(); // want: X25519
    var h = JWT.Encode(p, k, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM); // want: RSA-OAEP-SHA-256, AES-256-GCM
    var i = new Totp(k, mode: OtpHashMode.Sha256); // want: HMAC-SHA-256
    var j = new Totp(k); // want: HMAC-SHA-1
    var l = new RS256Algorithm(pub, priv); // want: RSA-PKCS1-1.5-SHA-256
    var m = new DkimSigner(k, d, s) { SignatureAlgorithm = DkimSignatureAlgorithm.RsaSha256 }; // want: RSA-PKCS1-1.5-SHA-256
    var n = Hasher.Hash(x); // want: BLAKE3
    var o = new Mechanism(CKM.CKM_AES_GCM, x); // want: AES-GCM
    var q = Argon2.Verify(h, p); // want: Argon2
    var r = GeneratorUtilities.GetKeyPairGenerator("Ed25519"); // want: Ed25519
    var s = ECNamedCurveTable.GetByName("secp256k1"); // want: EC-secp256k1
    var t = SymmetricKeyAlgorithmTag.Aes256; // want: AES-256
    var u = SecretBox.GenerateNonce(); var v = CompressionAlgorithmTag.Zip;
  }
}
`)
	check(t, "App.cs", `using App;
class PasswordHasher {
  void F() {
    var a = SignatureAlgorithm.Ed25519; var b = KeySpec.RSA_2048; var c = new Totp(x); var d = Hasher.Hash(x);
    var e = EncryptionAlgorithm.Aes256; var f = SecretBox.Create(m); var g = new PasswordHasher(); var h = JwsAlgorithm.HS256;
    var i = KeyType.Rsa; var j = new Secp256k1(); var k = AeadAlgorithm.Aes256Gcm;
  }
}
`)
}

// The gems of Ruby, with names that are like theirs.
func TestRubyLibraries(t *testing.T) {
	check(t, "user.rb", `class User < ApplicationRecord
  devise :database_authenticatable, :recoverable # want: bcrypt
  has_secure_password # want: bcrypt
  has_secure_password :recovery, validations: false # want: bcrypt
  encrypts :email, deterministic: true # want: AES-256-GCM
  has_encrypted :phone, :address # want: AES-256-GCM
  attr_encrypted :ssn, key: :k, algorithm: 'aes-256-cbc' # want: AES-256-CBC
  blind_index :phone # want: Argon2
  blind_index :address, algorithm: :pbkdf2_sha256 # want: PBKDF2-HMAC-SHA-256
  validates :encrypts, presence: true
  belongs_to :sha256
  def encrypts; self.encrypts? && x.encrypts(:a); end
end
`)
	check(t, "lib.rb", `require 'json/jwt'
ALGS = %i[ES256 none]
JWT.encode(payload, key, :RS512) # want: RSA-PKCS1-1.5-SHA-512
JWT.decode(token, key, true, algorithms: ALGS) # want: ECDSA-P-256-SHA-256
JSON::JWT.new(claims).sign(key, :PS256) # want: RSA-PSS-SHA-256
JSON::JWT.decode(token, key)
JWE.encrypt(data, key, enc: 'A192GCM', alg: 'A256KW') # want: AES-256-KW, AES-192-GCM
OpenSSL::Cipher::AES.new(256, :CBC) # want: AES-256-CBC
OpenSSL::Cipher::AES256.new(:GCM) # want: AES-256-GCM
OpenSSL::Cipher::AES256.new(mode) # want: AES-256
OpenSSL::Cipher.new(:"aes-128-ctr") # want: AES-128-CTR
key.sign_pss('SHA256', data, salt_length: :max, mgf1_hash: 'SHA256') # want: RSA-PSS
ctx = OpenSSL::SSL::SSLContext.new(:TLSv1_2) # want: TLS 1.2
OpenSSL::PKey::EC::Group.new('secp384r1') # want: EC-P-384
ROTP::TOTP.new(secret, issuer: 'x') # want: HMAC-SHA-1
ROTP::HOTP.new(secret, digest: 'sha512') # want: HMAC-SHA-512
RbNaCl::AEAD::XChaCha20Poly1305IETF.new(key) # want: XChaCha20-Poly1305
RbNaCl::Hash.sha256(x); RbNaCl::Random.random_bytes(3) # want: SHA-256
RbNaCl::PasswordHash.scrypt(p, s, 1, 2) # want: scrypt
Net::SSH.start(host, user, encryption: %w[aes256-ctr # want: 3DES-CBC, AES-256-CTR, HMAC-SHA-1
  3des-cbc], hmac: 'hmac-sha1') { }
cookies.encrypted[:token] = x # want: AES
cookies.signed.permanent[:id] = 1 # want: HMAC
cookies[:signed] = 1; cookies.delete(:encrypted)
ActiveSupport::MessageVerifier.new(secret, digest: 'SHA256') # want: HMAC-SHA-256
ActiveSupport::KeyGenerator.new(secret, iterations: 1000) # want: PBKDF2
settings.security[:signature_method] = XMLSecurity::Document::RSA_SHA256 # want: RSA-PKCS1-1.5-SHA-256
settings.security[:canon] = XMLSecurity::Document::C14N
uri = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc' # want: AES-128-CBC
Lockbox.new(key: key, algorithm: 'xchacha20').encrypt(x) # want: XChaCha20
COSE::Algorithm.by_name('ES384') # want: ECDSA-P-384-SHA-384
SSHKey.generate(type: 'RSA', bits: 4096) # want: RSA-4096
ECDSA::Group::Secp256k1.generator # want: EC-secp256k1
a = cond ? :x:y; b = "a:sha1"; c = { sha256: 1, 'md5': 2 }; d = x % w[1]
OtherLockbox.new(algorithm: 'aes-gcm'); Style.encrypts :x
`)
}

// The libraries of PHP, with names that are like theirs.
func TestPHPLibraries(t *testing.T) {
	check(t, "jwt.php", `<?php
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Jose\Component\Signature\Algorithm\{ES256, PS512, MLDSA65};
use Jose\Component\Encryption\Algorithm\KeyEncryption\RSAOAEP256;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256CBCHS512;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\KeyManagement\JWKFactory;
use Cose\Algorithms;
use Cose\Algorithm\Signature\RSA\RS1;
use Firebase\JWT\{JWT, Key};
use Tymon\JWTAuth\Providers\JWT\Provider;
$c = Configuration::forAsymmetricSigner(new Sha256(), $k, $p); // want: RSA-PKCS1-1.5-SHA-256
$h = new Signer\Hmac\Sha512(); // want: HMAC-SHA-512
$e = \Lcobucci\JWT\Signer\Ecdsa\Sha384::create(); // want: ECDSA-SHA-384
$x = InMemory::plainText('sha256'); $y = new Sha384();
$m = new AlgorithmManager([new ES256(), new PS512()]); // want: ECDSA-P-256-SHA-256, RSA-PSS-SHA-512
$q = new MLDSA65(); // want: ML-DSA-65
$b = new JWEBuilder(new AlgorithmManager([new RSAOAEP256(), new A256CBCHS512()])); // want: RSA-OAEP-SHA-256, AES-256-CBC
$j = JWKFactory::createRSAKey(4096); // want: RSA-4096
$j = JWKFactory::createECKey('P-384'); // want: EC-P-384
$j = $factory->okp('X25519'); // want: X25519
$a = [Algorithms::COSE_ALGORITHM_ES384, Algorithms::COSE_ALGORITHM_RS1]; // want: ECDSA-P-384-SHA-384, RSA-PKCS1-1.5-SHA-1
$a = new RS1(); // want: RSA-PKCS1-1.5-SHA-1
$t = JWT::encode($payload, $key, 'ES256K'); // want: ECDSA-secp256k1-SHA-256
$t = JWT::decode($jwt, new Key($pem, 'PS256')); // want: RSA-PSS-SHA-256
$z = Provider::ALGO_RS512; // want: RSA-PKCS1-1.5-SHA-512
`)
	check(t, "crypt.php", `<?php
use Defuse\Crypto\Crypto;
use ParagonIE\Halite\KeyFactory;
use ParagonIE\Halite\Symmetric\Crypto as Symmetric;
use ParagonIE\Paseto\Protocol\Version4;
use Illuminate\Support\Facades\{Crypt, Hash};
use Illuminate\Encryption\Encrypter;
use Symfony\Component\PasswordHasher\Hasher\{NativePasswordHasher, Pbkdf2PasswordHasher};
use OTPHP\TOTP;
use Zend\Crypt\BlockCipher;
use phpseclib\Crypt\{AES, RSA};
use Cake\Utility\Security;
Crypto::encryptWithPassword($m, $p); // want: AES-256-CTR, HMAC-SHA-256, PBKDF2-HMAC-SHA-256
Symmetric::authenticate($m, $k); // want: BLAKE2b
Symmetric::encrypt($m, $k); // want: BLAKE2b, Cipher chosen at run time
KeyFactory::generateEncryptionKeyPair(); // want: X25519
KeyFactory::loadEncryptionKey($path);
Version4::sign($m, $k); // want: Ed25519
Crypt::encryptString($v); // want: AES
Hash::make($p); // want: bcrypt
Hash::info($p); $aliases = ['Crypt' => Crypt::class];
new Encrypter($k, 'AES-256-GCM'); // want: AES-256-GCM
new Encrypter($k); // want: AES-128-CBC
new NativePasswordHasher(3, 65536); // want: bcrypt
new NativePasswordHasher(3, 65536, 4, \PASSWORD_ARGON2ID); // want: Argon2
new Pbkdf2PasswordHasher('sha256'); // want: PBKDF2-HMAC-SHA-256
TOTP::create($s, 30, 'sha512'); // want: HMAC-SHA-512
TOTP::create($s); // want: HMAC-SHA-1
$otp->setDigest('sha256'); // want: HMAC-SHA-256
BlockCipher::factory('openssl', ['algo' => 'aes']); // want: AES
$c = new AES(AES::MODE_CTR); // want: AES-CTR
$r->setEncryptionMode(RSA::ENCRYPTION_OAEP); // want: RSA-OAEP
Security::encrypt($m, $k); // want: AES-256-CBC, HMAC-SHA-256
password_hash($p, PASSWORD_ARGON2I); // want: Argon2
password_hash($p, null);
$repository->encrypt($m); $cache->make($k); Style::make('aes');
`)
	check(t, "ext.php", `<?php
sodium_crypto_secretstream_xchacha20poly1305_init_push($k); // want: XChaCha20-Poly1305
sodium_crypto_kem_mlkem768_keypair(); // want: ML-KEM-768
sodium_crypto_sign_verify_detached($s, $m, $k); // want: Ed25519
openssl_sign($d, $s, $k, OPENSSL_ALGO_RMD160); // want: RIPEMD-160
openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED25519]); // want: Ed25519
openssl_seal($d, $s, $e, [$k], 'aes-256-cbc', $iv); // want: AES-256-CBC
mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_CBC); // want: AES
mcrypt_encrypt(MCRYPT_RIJNDAEL_256, $k, $d, MCRYPT_MODE_CBC);
stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT); // want: TLS 1.1
stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2); // want: TLS 1.2
$k = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, ['type' => 'public']); // want: RSA-OAEP
$k->addReference($d, \RobRichards\XMLSecLibs\XMLSecurityDSig::SHA1); // want: SHA-1
$k->setCanonicalMethod(\RobRichards\XMLSecLibs\XMLSecurityDSig::EXC_C14N);
sodium_memzero($k); Other::RSA_SHA256;
$user->generatePasswordHash($p); $factory->rsa(2048); $o->setDigest('sha256');
`)
}

func TestMatch(t *testing.T) {
	d := detector{}
	all := detector{options: options{Tests: true, Dependencies: true}}
	for name, want := range map[string][2]bool{
		"src/a.py": {true, true}, "a.tsx": {true, true}, "a.d.ts": {false, false}, "a.txt": {false, false}, "a.swift": {true, true}, "a.lua": {false, false}, "AppTests/a.swift": {false, true}, "Pods/x/a.m": {false, true}, "deps/x/a.ex": {false, true}, "deps/a.rs": {true, true},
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
				newMatcher(s, lang, lang).run()
			}
		}
	}
	parse("x", "unknown")
}

func FuzzParse(f *testing.F) {
	f.Add("import crypto from 'crypto'; crypto.createHash('md5')")
	f.Fuzz(func(_ *testing.T, src string) {
		for lang := range catalog {
			newMatcher(src, lang, lang).run()
		}
	})
}

func TestPythonLibraries(t *testing.T) {
	check(t, "libs.py", `import sha3, blake3, pyaes, pyotp, pysodium, asyncssh, paramiko, oqs, web3
import nacl.bindings as nb
from Cryptodome.Cipher import AES
from Cryptodome.Signature import pss
from Crypto.PublicKey import MLKEM
from cryptography import x509
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import hpke
from cryptography.x509.oid import SignatureAlgorithmOID as Oid
from passlib.context import CryptContext
from passlib.hash import pbkdf2_sha256, sha512_crypt
from werkzeug.security import generate_password_hash
from itsdangerous import URLSafeTimedSerializer
from itsdangerous.signer import Signer
from django.utils.crypto import salted_hmac
from M2Crypto import EVP, RSA, EC, SSL
from OpenSSL import crypto, SSL as ossl
from oscrypto import symmetric, asymmetric
from jose import jwe, jwk
from jose.constants import ALGORITHMS
from joserfc import jwt, jwk as keys
from jwcrypto import jwk as jw, jwe as je, jws
from jwcrypto.common import json_encode
from tink import aead, signature, jwt as tjwt
from signxml import XMLSigner, SignatureMethod, DigestAlgorithm
import xmlsec, hashlib, pkcs11, PyKCS11
from pyhpke import KEMId, AEADId
from pgpy.constants import SymmetricKeyAlgorithm, HashAlgorithm, PubKeyAlgorithm
from kyber_py.ml_kem import ML_KEM_768
from pqcrypto.sign import ml_dsa_65
from gmssl import sm3, sm4
from fastecdsa.curve import P256
import hkdf

sha3.keccak_256(x)  # want: Keccak-256
blake3.blake3(x)  # want: BLAKE3
pyaes.AESModeOfOperationCTR(key)  # want: AES-CTR
pyotp.TOTP(s)  # want: HMAC-SHA-1
pyotp.TOTP(s, digest=hashlib.sha256)  # want: HMAC-SHA-256, SHA-256
pysodium.crypto_aead_xchacha20poly1305_ietf_encrypt(m)  # want: XChaCha20-Poly1305
nb.crypto_pwhash_scryptsalsa208sha256_str(m)  # want: scrypt
nb.crypto_scalarmult_ristretto255(m), nb.crypto_secretbox_NONCEBYTES # want: ristretto255
asyncssh.generate_private_key("ssh-ed25519")  # want: Ed25519
paramiko.RSAKey.generate(3072)  # want: RSA-3072
oqs.KeyEncapsulation("ML-KEM-768")  # want: ML-KEM-768
web3.Web3.keccak(text="x")  # want: Keccak-256
AES.new(key, AES.MODE_GCM)  # want: AES-GCM
pss.new(key)  # want: RSA-PSS
MLKEM.ML_KEM_768  # want: ML-KEM-768
TripleDES(key)  # want: 3DES
hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)  # want: AES-128-GCM, HKDF-SHA-256, HPKE, ML-KEM-768, X25519
Oid.RSA_WITH_SHA1, Oid.ECDSA_WITH_SHA256, Oid.ML_DSA_65  # want: ECDSA-SHA-256, ML-DSA-65, RSA-PKCS1-1.5-SHA-1
CryptContext(schemes=["argon2", "bcrypt_sha256", "pbkdf2_sha512"])  # want: Argon2, PBKDF2-HMAC-SHA-512, bcrypt
pbkdf2_sha256.hash(p), sha512_crypt.verify(p, h)  # want: PBKDF2-HMAC-SHA-256, SHA-512
generate_password_hash(p)  # want: scrypt
generate_password_hash(p, method="pbkdf2:sha256:600000")  # want: PBKDF2-HMAC-SHA-256
URLSafeTimedSerializer(k)  # want: HMAC-SHA-1
Signer(k, digest_method=hashlib.sha512)  # want: HMAC-SHA-512, SHA-512
salted_hmac(s, v, algorithm="sha256")  # want: HMAC-SHA-256
EVP.Cipher(alg="aes_256_cbc", key=k)  # want: AES-256-CBC
EVP.HMAC(k)  # want: HMAC-SHA-256
RSA.gen_key(2048, 65537)  # want: RSA-2048
EC.gen_params(EC.NID_secp384r1)  # want: EC, EC-P-384
key.generate_key(crypto.TYPE_RSA, 2048)  # want: RSA, RSA-2048
cert.sign(key, "sha256")  # want: SHA-256
other.sign(key, digest)
ossl.Context(ossl.TLSv1_1_METHOD)  # want: TLS 1.1
symmetric.aes_cbc_pkcs7_encrypt(k, d)  # want: AES-CBC
asymmetric.generate_pair("ec", curve="secp256r1")  # want: EC-P-256
jwe.encrypt(p, k, algorithm="RSA-OAEP-256", encryption="A256GCM")  # want: AES-256-GCM, RSA-OAEP-SHA-256
jwk.construct(k, ALGORITHMS.RS256)  # want: RSA-PKCS1-1.5-SHA-256
jwt.encode({"alg": "ES384"}, claims, k)  # want: ECDSA-P-384-SHA-384
keys.generate_key("EC", "P-256"), keys.RSAKey.generate_key(4096)  # want: EC-P-256, RSA-4096
jw.JWK.generate(kty="oct", size=256)
jw.JWK.generate(kty="OKP", crv="Ed25519")  # want: Ed25519
je.JWE(p, json_encode({"alg": "A256KW", "enc": "A128CBC-HS256"}))  # want: AES-128-CBC, AES-256-KW
token.add_signature(k, None, json_encode({"alg": "HS512"}))  # want: HMAC-SHA-512
aead.aead_key_templates.AES256_GCM  # want: AES-256-GCM
signature.signature_key_templates.ML_DSA_65, tjwt.jwt_es256_template()  # want: ECDSA-P-256-SHA-256, ML-DSA-65
XMLSigner(signature_algorithm="rsa-sha512", digest_algorithm="sha256")  # want: RSA-PKCS1-1.5-SHA-512, SHA-256
SignatureMethod.ECDSA_SHA3_256, SignatureMethod.SHA256_RSA_MGF1, DigestAlgorithm.SHA1  # want: ECDSA-SHA3-256, RSA-PSS-SHA-256, SHA-1
xmlsec.constants.TransformRsaSha1, xmlsec.Transform.RSA_SHA256, xmlsec.constants.TransformAes128Cbc  # want: AES-128-CBC, RSA-PKCS1-1.5-SHA-1, RSA-PKCS1-1.5-SHA-256
pkcs11.Mechanism.AES_CBC_PAD, pkcs11.KeyType.RSA, PyKCS11.CKM_SHA256_RSA_PKCS  # want: AES-CBC, RSA, RSA-PKCS1-1.5-SHA-256
KEMId.DHKEM_P256_HKDF_SHA256, AEADId.CHACHA20_POLY1305  # want: ChaCha20-Poly1305, ECDH-P-256
SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA1, PubKeyAlgorithm.EdDSA  # want: AES-256, Ed25519, SHA-1
ML_KEM_768.keygen(), ml_dsa_65.keygen()  # want: ML-DSA-65, ML-KEM-768
sm3.sm3_hash(m), sm4.CryptSM4()  # want: SM3, SM4
P256.G  # want: EC-P-256
hkdf.Hkdf(salt, m)  # want: HKDF-SHA-512
ALG = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"  # want: RSA-PKCS1-1.5-SHA-256
C14N = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
PASSWORD_HASHERS = ["django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher"]  # want: PBKDF2-HMAC-SHA-1
`)
}

func TestJavaScriptLibraries(t *testing.T) {
	check(t, "libs.ts", `import { SignJWT, EncryptJWT, jwtVerify, generateKeyPair } from 'jose';
import CryptoES from 'crypto-es';
import forge from 'node-forge';
import _sodium from 'libsodium-wrappers';
import quick from 'react-native-quick-crypto';
import { pbkdf2Sync } from 'pbkdf2';
import createHash from 'create-hash/browser.js';
import jsSHA from 'npm:jssha@3.3.1/sha512';
import { sha3_256, keccak256 } from 'js-sha3';
import { createSHA256, argon2id, md5 as wasm } from 'hash-wasm';
import { gcmsiv, cbc } from '@noble/ciphers/aes.js';
import { argon2idAsync } from '@noble/hashes/argon2';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import * as openpgp from 'openpgp';
import NodeRSA from 'node-rsa';
import aesjs from 'aes-js';
import { ethers } from 'ethers';
import { privateKeyToAccount } from 'viem/accounts';
import { DhkemP256HkdfSha256, Aes128Gcm, HkdfSha256 } from '@hpke/core';
import { MlKem768 } from 'mlkem';
import { createMLDSA65 } from '@oqs/liboqs-js';
import { createSigner } from 'fast-jwt';
import nodeJose from 'node-jose';
import jwtSimple from 'jwt-simple';
import { expressjwt } from 'express-jwt';
import { JwtModule } from '@nestjs/jwt';
import tls from 'node:tls';
import * as Crypto from 'expo-crypto';
import * as pkcs11js from 'pkcs11js';
import Iron from '@hapi/iron';
import objectHash from 'object-hash';
import { AES } from '@stablelib/aes';
import { KJUR, KEYUTIL } from 'jsrsasign';
import { sm2 } from 'sm-crypto';
import { aead, signature } from 'tink-crypto';
import sjcl from 'sjcl';

await new SignJWT(claims) // the header is on another line
  .setProtectedHeader({ alg: 'ES256' }); // want: ECDSA-P-256-SHA-256
new EncryptJWT(c).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }); // want: AES-256-GCM
new EncryptJWT(c).setProtectedHeader({ alg: 'dir' });
jwtVerify(t, k, { algorithms: ['RS256'] }); // want: RSA-PKCS1-1.5-SHA-256
generateKeyPair('PS256', { modulusLength: 3072 }); // want: RSA-PSS-SHA-256-3072
CryptoES.AES.encrypt(m, k, { mode: CryptoES.mode.CTR }); // want: AES-CTR
forge.md.sha512.create(); // want: SHA-512
_sodium.crypto_secretbox_easy(m, n, k); // want: XSalsa20-Poly1305
this.lib.crypto_sign_detached(m, k); // want: Ed25519
quick.createCipheriv('aes-128-gcm', k, n); // want: AES-128-GCM
pbkdf2Sync(p, s, 1, 32, 'sha512'); // want: PBKDF2-HMAC-SHA-512
createHash('ripemd160'); // want: RIPEMD-160
new jsSHA("SHA-512", "TEXT"); // want: SHA-512
sha3_256(m) + keccak256(m); // want: Keccak-256, SHA3-256
await createSHA256(); await argon2id({}); wasm(m); // want: Argon2, MD5, SHA-256
gcmsiv(k, n); cbc(k, n); // want: AES-CBC, AES-GCM-SIV
await argon2idAsync(p, s, {}); // want: Argon2
slh_dsa_sha2_128f.keygen(); // want: SLH-DSA-SHA2-128f
openpgp.generateKey({ type: 'rsa', rsaBits: 4096 }); // want: RSA-4096
openpgp.config.preferredSymmetricAlgorithm = openpgp.enums.symmetric.aes256; // want: AES-256
new NodeRSA({ b: 2048 }); // want: RSA-2048
rsa.setOptions({ signingScheme: 'pkcs1-sha256' }); // want: RSA-PKCS1-1.5-SHA-256
rsa.setOptions({ environment: 'browser' });
new aesjs.ModeOfOperation.ctr(k); // want: AES-CTR
ethers.utils.keccak256(m); // want: Keccak-256
privateKeyToAccount(k); // want: ECDSA-secp256k1
[new DhkemP256HkdfSha256(), new HkdfSha256(), new Aes128Gcm()]; // want: AES-128-GCM, ECDH-P-256, HKDF-SHA-256
new MlKem768(); // want: ML-KEM-768
await createMLDSA65(); // want: ML-DSA-65
createSigner({ key, algorithm: 'EdDSA' }); // want: Ed25519
createSigner({ key });
nodeJose.JWE.createEncrypt({ contentAlg: 'A128GCM', fields: { alg: 'RSA-OAEP' } }, k); // want: AES-128-GCM, RSA-OAEP-SHA-1
keystore.generate('RSA', 2048); keystore.generate('oct', 256); // want: RSA-2048
jwtSimple.encode(p, k); // want: HMAC-SHA-256
expressjwt({ secret, algorithms: ['HS384'] }); // want: HMAC-SHA-384
JwtModule.register({ signOptions: { algorithm: 'RS512' } }); // want: RSA-PKCS1-1.5-SHA-512
tls.createServer({ minVersion: 'TLSv1.2', cert }); // want: TLS 1.2
tls.connect({ host });
Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, m); // want: SHA-256
s.C_SignInit(h, { mechanism: pkcs11js.CKM_ECDSA_SHA256 }, k); // want: ECDSA-SHA-256
Iron.seal(o, p, Iron.defaults); // want: AES-256-CBC, HMAC-SHA-256, PBKDF2-HMAC-SHA-1
objectHash(o); objectHash(o, { algorithm: 'md5' }); // want: MD5, SHA-1
new AES(k); // want: AES
new KJUR.crypto.Signature({ alg: 'SHA256withECDSA' }); // want: ECDSA-SHA-256
KEYUTIL.generateKeypair('EC', 'secp256r1'); // want: EC-P-256
aead.aes256GcmNoPrefixKeyTemplate(); signature.ecdsaP384KeyTemplate(); // want: AES-256-GCM, ECDSA-P-384
sm2.doSignature(m, k); // want: SM2
sjcl.encrypt(p, m); // want: AES-CCM, PBKDF2-HMAC-SHA-256
sig.signatureAlgorithm = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'; // want: RSA-PKCS1-1.5-SHA-1
`)
	check(t, "page.js", "CryptoJS.MD5(m); // want: MD5\nnew JSEncrypt(); // want: RSA-PKCS1-1.5\nBun.password.hash(p); // want: Argon2\nwindow.x.MD5(m); foo.crypto_sign(m); a.register({ algorithm: 'HS256' });\n")
}

// The names are those of the crates, as published.
func TestRustLibraries(t *testing.T) {
	check(t, "tls.rs", `use rustls::crypto::ring::{cipher_suite, kx_group};
use rustls::{version, ProtocolVersion, SignatureScheme, CipherSuite};
use native_tls::{Protocol, TlsConnector};
use rcgen::{KeyPair, PKCS_ECDSA_P384_SHA384, PKCS_ED25519};
fn f() {
    let s = [cipher_suite::TLS13_AES_256_GCM_SHA384]; // want: AES-256-GCM, HKDF-SHA-384
    let c = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256; // want: AES-128-GCM, ECDH, RSA-PKCS1-1.5, SHA-256
    let k = [kx_group::X25519MLKEM768]; // want: ML-KEM-768, X25519
    let g = kx_group::SECP256R1; // want: ECDH-P-256
    config.with_protocol_versions(&[&version::TLS13]); // want: TLS 1.3
    if v == ProtocolVersion::TLSv1_2 {} // want: TLS 1.2
    let v = vec![SignatureScheme::RSA_PSS_SHA256, // want: RSA-PSS-SHA-256
        SignatureScheme::ECDSA_NISTP384_SHA384, // want: ECDSA-P-384-SHA-384
        SignatureScheme::ED25519]; // want: Ed25519
    b.min_protocol_version(Some(Protocol::Tlsv10)); // want: TLS 1.0
    let cert = rcgen::generate_simple_self_signed(names); // want: ECDSA-P-256-SHA-256
    let k = KeyPair::generate_for(&PKCS_ED25519); // want: Ed25519
    let k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384); // want: ECDSA-P-384-SHA-384
    let p = version::CURRENT; let q = SignatureScheme::Unknown(3); let r = CipherSuite::Unknown(1);
}
`)
	check(t, "openssl.rs", `use openssl::{symm::Cipher, hash::MessageDigest, ssl::SslVersion, pkey::{PKey, Id}, nid::Nid, rsa::{Rsa, Padding}, sha};
fn f() {
    let c = Cipher::des_ede3_cfb64(); // want: 3DES-CFB
    let c = Cipher::camellia_256_cbc(); // want: CAMELLIA-256-CBC
    let c = Cipher::sm4_ctr(); // want: SM4-CTR
    let h = MessageDigest::sha3_384(); // want: SHA3-384
    let h = MessageDigest::ripemd160(); // want: RIPEMD-160
    b.set_min_proto_version(Some(SslVersion::TLS1_1)); // want: TLS 1.1
    let k = PKey::generate_ed25519()?; // want: Ed25519
    if k.id() == Id::X25519 {} // want: X25519
    r.public_encrypt(d, o, Padding::PKCS1_OAEP); // want: RSA-OAEP
    let h = sha::Sha256::new(); // want: SHA-256
    openssl::pkcs5::pbkdf2_hmac(p, s, 1000, h, &mut k); // want: PBKDF2
    let c = Cipher::from_nid(n); let n = Nid::COMMONNAME; let x = Cipher::describe();
}
`)
	check(t, "aws.rs", `use aws_lc_rs::{signature::{self, RsaKeyPair}, kem::ML_KEM_768, cipher, rsa::OAEP_SHA256_MGF1SHA256, aead};
fn f() {
    let a = &signature::ECDSA_P521_SHA512_ASN1; // want: ECDSA-P-521-SHA-512
    let a = &signature::RSA_PKCS1_2048_8192_SHA256; // want: RSA-PKCS1-1.5-SHA-256
    let k = RsaKeyPair::from_pkcs8(d); // want: RSA
    let k = DecapsulationKey::generate(&ML_KEM_768); // want: ML-KEM-768
    let c = &cipher::AES_256; // want: AES-256
    let o = &OAEP_SHA256_MGF1SHA256; // want: RSA-OAEP-SHA-256
    let n = aead::NONCE_LEN; let m = cipher::AES_256_KEY_LEN;
}
`)
	check(t, "crypto.rs", `use aes::{Aes128, Aes256};
use crypto_box::{SalsaBox, aead::Aead};
use blake2::{Blake2b256, Digest};
use curve25519_dalek::ristretto::RistrettoPoint;
type Enc = cbc::Encryptor<Aes256>; // want: AES-256-CBC
type Ctr = ctr::Ctr128BE<Aes128>; // want: AES-128-CTR
fn f() {
    let b = SalsaBox::new(&p, &s); // want: X25519, XSalsa20-Poly1305
    let h = Blake2b256::digest(x); // want: BLAKE2b
    let p = RistrettoPoint::random(&mut rng); // want: ristretto255
    let k = secp256k1::SecretKey::new(&mut rng); // want: EC-secp256k1
    let t = ascon_aead::AsconAead128::new(&k); // want: Ascon
    let c = Encryptor::new(w); let d = zstd::Encoder::new(w);
}
`)
	check(t, "pq.rs", `use libcrux_ml_kem::mlkem768;
use fips204::ml_dsa_65;
use fips205::slh_dsa_shake_128s as slh;
use pqcrypto_kyber::kyber768;
use oqs::{kem, sig};
fn f() {
    let k = mlkem768::generate_key_pair(r); // want: ML-KEM-768
    let (p, s) = ml_dsa_65::try_keygen()?; // want: ML-DSA-65
    let (p, s) = slh::try_keygen()?; // want: SLH-DSA-SHAKE-128s
    let (p, s) = kyber768::keypair(); // want: Kyber
    let a = kem::Kem::new(kem::Algorithm::MlKem1024); // want: ML-KEM-1024
    let a = sig::Sig::new(sig::Algorithm::Falcon512); // want: Falcon
    let n = fips204::Ph::NONE; let m = kem::Algorithm::Other;
}
`)
	check(t, "ssh.rs", `use russh::{cipher, kex, mac, Preferred};
use ssh_key::{Algorithm, EcdsaCurve};
fn f() {
    let p = [kex::CURVE25519, kex::DH_G14_SHA256]; // want: FFDH, X25519
    let c = [cipher::CHACHA20_POLY1305, cipher::AES_256_CTR]; // want: AES-256-CTR, ChaCha20-Poly1305
    let m = [mac::HMAC_SHA512_ETM]; // want: HMAC-SHA-512
    let k = PrivateKey::random(&mut r, Algorithm::Ed25519); // want: Ed25519
    let n = [cipher::NONE, cipher::CLEAR, kex::NONE, mac::NONE];
}
`)
	check(t, "pgp.rs", `use sequoia_openpgp as openpgp;
use openpgp::types::{HashAlgorithm, SymmetricAlgorithm};
use openpgp::cert::prelude::*;
fn f() {
    b.set_cipher_suite(CipherSuite::RSA4k); // want: RSA-4096
    b.set_cipher_suite(CipherSuite::Cv25519); // want: Ed25519, X25519
    let h = HashAlgorithm::SHA512; // want: SHA-512
    let s = SymmetricAlgorithm::AES256; // want: AES-256
    let u = SymmetricAlgorithm::Unencrypted;
}
`)
	check(t, "tokens.rs", `use jwt_simple::prelude::*;
use josekit::{jws::RS256, jwe::{self, RSA_OAEP_256}};
use snow::Builder;
fn f() {
    let k = HS256Key::generate(); // want: HMAC-SHA-256
    let k = ES384KeyPair::generate(); // want: ECDSA-P-384-SHA-384
    let s = RS256.signer_from_pem(k); // want: RSA-PKCS1-1.5-SHA-256
    let e = RSA_OAEP_256.encrypter_from_pem(k); // want: RSA-OAEP-SHA-256
    let b = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse()?); // want: BLAKE2s, ChaCha20-Poly1305, X25519
    let k = orion::aead::SecretKey::default(); // want: XChaCha20-Poly1305
    let c = Claims::create(d); let n = "Noise_level";
}
`)
	check(t, "hsm.rs", `use cryptoki::mechanism::{Mechanism, MechanismType};
fn f() {
    s.sign(&Mechanism::Sha256RsaPkcs, k, d); // want: RSA-PKCS1-1.5-SHA-256
    s.encrypt(&Mechanism::AesCbcPad(iv), k, d); // want: AES-CBC
    if m == MechanismType::ECDSA_SHA384 {} // want: ECDSA-SHA-384
    s.derive(&Mechanism::ConcatenateBaseAndKey(h), k, t);
}
`)
	check(t, "lib.rs", `mod x448;
mod md5;
fn f() { x448::x448(k, u); md5::compute(d); let h = sha1_smol::Sha1::new(); } // want: SHA-1
`)
	// The same names, of something else.
	check(t, "other.rs", `use game::{Mechanism, Algorithm, HashAlgorithm, CipherSuite};
fn f() {
    let a = Algorithm::Rsa; let b = HashAlgorithm::Fast; let m = Mechanism::Ecdsa; let c = CipherSuite::RSA4k;
    let x = Encryptor::new(k); let i = Id::X25519; let k = kx_group::X25519; let t = version::TLS12;
}
`)
}

func TestNoble(t *testing.T) {
	check(t, "a.ts", `import { kt128, kmac256, tuplehash128 } from '@noble/hashes/sha3-addons.js';
import { blake256 } from '@noble/hashes/blake1.js';
import { extract } from '@noble/hashes/hkdf.js';
import { ristretto255 } from '@noble/curves/ed25519.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { chacha12, rngChacha20 } from '@noble/ciphers/chacha.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import { extract as unzip } from './zip.js';
const a = kt128(x); // want: KT128
const b = kmac256(k, x); // want: KMAC256
const c = tuplehash128([x]); // want: TupleHash128
const d = blake256(x); // want: BLAKE
const e = extract(sha, k); // want: HKDF
const p = ristretto255.Point.BASE; // want: ristretto255
const s = schnorr.sign(m, k); // want: Schnorr
const f = chacha12(k, n, x); // want: ChaCha12
const g = ml_kem768_x25519.keygen(); // want: ML-KEM-768, X25519
const h = bytesToHex(randomBytes(32)); unzip(h); schnorrkel(h);
`)
}

// What a project implements by itself is there, whatever it is called by the libraries.
func TestOwnImplementations(t *testing.T) {
	check(t, "a.c", `#include "blake2.h"
void blowfish_encrypt(ctx *c, u32 *x) { // want: Blowfish
  x[0] ^= c->p[0];
}
static inline uint64_t siphash(const void *d, size_t n) { return 0; } // want: SipHash
int blake2s_final(blake2s_state *S, void *out, size_t n) { return 0; } // want: BLAKE2s
static void vpn_hmac_md5_init(struct x *c) { } // want: HMAC-MD5
void SHA256_Transform(SHA256_CTX *c) { } // want: SHA-256
void curve25519_scalarmult(u8 *o) { } // want: X25519
void aes256_key_expansion(u8 *k) { } // want: AES-256
int my_sha512_256_init(void *c) { return 1; } // want: SHA-512/256
static void SHA1(benchmark::Bench& bench) { }
const char *name(int v) { switch (v) { case TLS1_VERSION: return "TLSv1"; } }
int blake2s_init(blake2s_state *S, size_t n);
int get_sha1(const char *name) { return blake2s_update(name); }
int test_md5_update(void) { return 0; }
int sha1_file_name(int a) { return a; }
void arc4random_init(void) { }
void describe(void) { }
void des_moines(void) { }
void design_init(void) { }
int is_aes_encrypt(int a) { return a; }
struct sha256 { unsigned char b[32]; };
`)
	check(t, "a.cpp", `class RC4 { public: RC4(); }; // want: RC4
class Sha1Hash { char b[20]; };
class MD5;
class AesSettings { };
`)
	check(t, "a.cs", `using System.IO;
sealed class RC4 : SymmetricAlgorithm, ICryptoTransform { byte x; } // want: RC4
class MD4Managed : HashAlgorithm { byte x; } // want: MD4
class BlowfishKeyProvider { byte[] key; }
class Sha256Checksum { byte[] b; }
class AesOptions { }
`)
}

func TestSSHLibraries(t *testing.T) {
	check(t, "a.c", `#include <libssh/libssh.h>
#include <libssh2.h>
void f(void) {
  ssh_options_set(s, SSH_OPTIONS_CIPHERS_C_S, "aes256-ctr"); // want: AES-256-CTR
  ssh_options_set(s, SSH_OPTIONS_HOST, "example.com");
  switch (ssh_key_type(k)) { case SSH_KEYTYPE_ED25519: break; } // want: Ed25519
  ssh_pki_generate(SSH_KEYTYPE_ECDSA_P384, 0, &k); // want: ECDSA-P-384
  h = libssh2_hostkey_hash(s, LIBSSH2_HOSTKEY_HASH_SHA1); // want: SHA-1
  libssh2_session_method_pref(s, LIBSSH2_METHOD_KEX, "curve25519-sha256"); // want: SHA-256, X25519
  SSL_CTX_set_dh_auto(ctx, 1); // want: FFDH
  x = SSH_KEYTYPE_UNKNOWN;
}
`)
}

func TestSSHNet(t *testing.T) {
	check(t, "a.cs", `using Renci.SshNet;
using Renci.SshNet.Security;
class A { void F() {
  var k = new RsaKey(data); // want: RSA
  var e = new ED25519Key(data); // want: Ed25519
  var c = new AesGcmCipher(key, iv, 4); // want: AES-GCM
  var o = new Arc4Cipher(key, true); // want: RC4
  var f = new PrivateKeyFile("id_rsa");
} }
`)
	check(t, "b.cs", `using Shop.Doors;
class A { void F() { var k = new RsaKey(data); var c = new AesCipher(key); var s = new Ed25519Signer(); Sha512.Hash(x); } }
`)
	check(t, "c.cs", `using Chaos.NaCl;
class A { void F() {
  var s = new Ed25519Signer(); // want: Ed25519
  MontgomeryCurve25519.KeyExchange(pub, key); // want: X25519
  Sha512.Hash(x); // want: SHA-512
} }
`)
}

func TestCipherLists(t *testing.T) {
	check(t, "a.c", `#include <openssl/ssl.h>
#define CIPHERS "ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-SHA:!RC4" // want: AES-128-CBC, ChaCha20-Poly1305, ECDH, FFDH, HMAC-SHA-1, RSA-PKCS1-1.5
void f(void) {
  SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384"); // want: AES-256-GCM, ECDH, ECDSA, SHA-384
  SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!RC4-MD5");
  SSL_CTX_set_ecdh_auto(ctx, 1); // want: ECDH
  SSL_set_ecdh_auto(ssl, 0);
  p = "ECDHE-RSA is not a suite";
}
`)
	check(t, "a.cs", `using Duende.IdentityServer.Models;
class A { void F() { new Secret("x".Sha256()); } } // want: SHA-256
`)
	check(t, "b.cs", `class A { void F() { new Secret("x".Sha256()); } }`)
	check(t, "c.cs", `class A { void F() { c.ClientSecrets = [new Secret("x".Sha256())]; } } // want: SHA-256
`)
}

func TestSecp256k1(t *testing.T) {
	check(t, "a.cpp", `#include <secp256k1.h>
void f() {
  secp256k1_ecdsa_sign(ctx, &sig, h, key, nullptr, nullptr); // want: ECDSA-secp256k1
  secp256k1_ellswift_xdh(ctx, o, a, b, key, 0, h, n); // want: ECDH-secp256k1
  secp256k1_schnorrsig_verify(ctx, s, m, 32, &pk); // want: Schnorr
  secp256k1_context_create(0);
}
`)
}

func TestOwnClasses(t *testing.T) {
	check(t, "a.cpp", `#include "x.h"
CSHA1& CSHA1::Write(const unsigned char* d, size_t n) { return *this; } // want: SHA-1
void CSHA1::Finalize(unsigned char* h) { }
void ChaCha20Aligned::Crypt(span in) noexcept { } // want: ChaCha20
void CHKDF_HMAC_SHA256_L32::Expand32(int a) { } // want: HKDF
AEADChaCha20Poly1305::AEADChaCha20Poly1305(span key) { } // want: ChaCha20-Poly1305
void Sha1Info::Write(int a) { }
bool ecdh_compute_shared(ecdh_t *e) { return 1; } // want: ECDH
void design::Encrypt() { }
`)
	check(t, "b.cpp", `#include <botan/cipher_mode.h>
std::string name(int m) { return m ? "ChaCha20" : "Twofish/CBC"; } // want: ChaCha20, Twofish-CBC
void f(int m) { auto c = Botan::Cipher_Mode::create_or_throw(name(m), dir); }
`)
}

func TestForeign(t *testing.T) {
	check(t, "a.cs", `using System.Runtime.InteropServices;
class A {
  [DllImport("sodium")]
  public static extern int crypto_aead_chacha20poly1305_ietf_encrypt(byte[] c, ref ulong n); // want: ChaCha20-Poly1305
  [DllImport("mbed", EntryPoint = "mbedtls_md5_ret")] // want: MD5
  public static extern int md5_ret(byte[] input);
  [DllImport("kernel32.dll")]
  private static extern IntPtr LoadLibrary(string path);
  int crypto_box_easy(int a) { return a; }
}
`)
}

func TestSetsOfSuites(t *testing.T) {
	check(t, "a.cpp", `#include <argon2.h>
const char *c = "TLS_CHACHA20_POLY1305_SHA256:EECDH+AESGCM:" // want: AES-GCM, ChaCha20-Poly1305, ECDH, HKDF-SHA-256
   "EDH+aRSA+AESGCM";
class DHKeyExchange { int a; }; // want: FFDH
class tr_arc4 { int a; }; // want: RC4
class dh_settings { int a; };
void f() {
  argon2id_hash_raw(t, m, p, pwd, n, salt, k, out, l); // want: Argon2
  argon2_error_message(1);
  QSslDiffieHellmanParameters::fromEncoded(d); // want: FFDH
}
`)
}

// A name near two calls that take it at run time counts for both.
func TestCandidatesOfTwoCalls(t *testing.T) {
	check(t, "a.js", `const crypto = require('crypto');
const names = ['MD5']; // want: HMAC-MD5, MD5
function a(type) { return crypto.createHmac(type, key); } // want: Mac chosen at run time
function b(type) { return crypto.createHash(type); } // want: MessageDigest chosen at run time
`)
}

// These gaps came out of the comparison with other tools, on projects that were not used to write
// the rules.
func TestFromTheComparison(t *testing.T) {
	check(t, "a.cs", `using Jose.native;
class A { void F() {
  var h = OpenAlgorithmProvider(BCrypt.BCRYPT_CHAIN_MODE_GCM, BCrypt.MS_PRIMITIVE_PROVIDER);
  uint status = BCrypt.BCryptEncrypt(h, p, p.Length);
  var ok = BCrypt.CheckPassword(p, hash); // want: bcrypt
} }`)
	check(t, "b.cs", `namespace Jose.native {
public static class BCrypt {
  [DllImport("bcrypt.dll")]
  public static extern uint BCryptCloseAlgorithmProvider(IntPtr h, uint flags);
} }`)
	check(t, "c.cs", `public static class BCrypt { // want: bcrypt
  static byte[] salt; static int rounds;
}`)
	check(t, "a.c", `int32_t mz_crypt_pbkdf2(const uint8_t *password, int32_t n) { // want: PBKDF2
  return mz_x(password, n);
}
int my_check_md5(int a) { return a; }
int32_t mz_crypt_pbkdf2(const uint8_t *password, int32_t n);`)
	check(t, "a.go", `package a
import "github.com/jzelinskie/whirlpool"
var h = whirlpool.New() // want: Whirlpool`)
}
