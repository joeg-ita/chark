package sourcecode

import (
	"strings"
	"testing"
)

func TestSwift(t *testing.T) {
	check(t, "App/Vault.swift", `
import Foundation
import CryptoKit
@preconcurrency import struct CryptoSwift.AES
/* a comment /* SHA256.hash(data: d) */
let digest = SHA256.hash(data: data) // want: SHA-256
let old = Insecure.MD5.hash(data: data) // want: MD5
let mac = HMAC<SHA512>.authenticationCode(for: d, using: key) // want: HMAC-SHA-512, SHA-512
let box = try AES.GCM.seal(d, using: key) // want: AES-GCM
let w = try AES.KeyWrap.wrap(k, using: key) // want: AES-KW
let c = try ChaChaPoly.seal(d, using: key) // want: ChaCha20-Poly1305
let k1 = P256.Signing.PrivateKey() // want: ECDSA-P-256
let k2 = CryptoKit.Curve25519.KeyAgreement.PrivateKey() // want: X25519
let k3 = try SecureEnclave.P256.Signing.PrivateKey() // want: ECDSA-P-256
let k4 = try MLKEM768.PrivateKey() // want: ML-KEM-768
let s = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly // want: ChaCha20-Poly1305, HKDF-SHA-256, HPKE, X25519
print("digest \(SHA384.hash(data: Data("x".utf8))) of \(name)") // want: SHA-384
let text = """
  SHA256.hash \(SHA512.hash(data: d)) want: SHA-512
  """
let raw = #"SHA256.hash("x")"#
let size = SymmetricKey(size: .bits256)
struct SHA256 { }
func sha1(_ x: String) -> String { x }
store(MD5: digest, SHA1: other)
let name = self.sha256
`+"let x = 1\n")
	// The names of a library mean nothing without its import.
	check(t, "a.swift", "import Foundation\nlet x = SHA256.hash(data: d)\nlet y = AES.GCM.seal(d)\nlet z = d.sha256()\n")
}

func TestSwiftLibraries(t *testing.T) {
	check(t, "a.swift", `
import CryptoSwift
let a = try AES(key: k, blockMode: CBC(iv: iv), padding: .pkcs7) // want: AES-CBC
let b = try HMAC(key: k, variant: .sha2(.sha256)).authenticate(d) // want: HMAC-SHA-256
let c = HMAC(key: k) // want: HMAC-MD5
let d = try PKCS5.PBKDF2(password: p, salt: s, iterations: 4096, keyLength: 32, variant: .sha1).calculate() // want: PBKDF2-HMAC-SHA-1
let e = try HKDF(password: p, salt: s, variant: HMAC.Variant.sha384).calculate() // want: HKDF-SHA-384
let f = "x".md5() + d.sha256().toHexString() // want: MD5, SHA-256
let g = d.sha3(.keccak256) // want: Keccak-256
let g2 = d.sha3(.sha256) // want: SHA3-256
let g3 = HMAC(key: k, variant: .sha3(.sha512)) // want: HMAC-SHA3-512
let h = Digest.sha512(bytes) // want: SHA-512
let i = try RSA(keySize: 1024) // want: RSA-1024
let variant: HMAC.Variant = .sha2(.sha512)
let j = HMAC(key: k, variant: variant) // want: HMAC-SHA-512
let l = HMAC(key: k, variant: settings.kind) // want: Mac chosen at run time
`)
	check(t, "tokens.swift", `
import Vapor
import JWT
app.jwt.signers.use(.hs256(key: "secret")) // want: HMAC-SHA-256
let s = JWTSigner.rs512(key: k) // want: RSA-PKCS1-1.5-SHA-512
await app.jwt.keys.add(ecdsa: ES384PrivateKey(pem: p)) // want: ECDSA-P-384
let h = try Bcrypt.hash(password) // want: bcrypt
switch curve { case .es256: break }
func f() -> A { return .hs384(key: k) } // want: HMAC-SHA-384
`)
	check(t, "sodium.swift", `
import Sodium
let sodium = Sodium()
let c = sodium.secretBox.seal(message: m, secretKey: k) // want: XSalsa20-Poly1305
let p = sodium.box.keyPair() // want: X25519, XSalsa20-Poly1305
let h = sodium.pwHash.str(passwd: p, opsLimit: o, memLimit: l) // want: Argon2
sodium.randomBytes.buf(length: 3)
`)
	check(t, "extras.swift", `
import Crypto
import _CryptoExtras
let k = try _RSA.Signing.PrivateKey(keySize: .bits3072) // want: RSA-3072
let s = try k.signature(for: d, padding: .insecurePKCS1v1_5) // want: RSA-PKCS1-1.5
let d = try KDF.Insecure.PBKDF2.deriveKey(from: p, salt: s, using: .sha256, outputByteCount: 32, rounds: n) // want: PBKDF2-HMAC-SHA-256
`)
	check(t, "jose.swift", `
import JOSESwift
let h = JWEHeader(keyManagementAlgorithm: .RSAOAEP256, contentEncryptionAlgorithm: .A256GCM) // want: AES-256-GCM, RSA-OAEP-SHA-256
let j = JWSHeader(algorithm: .ES512) // want: ECDSA-P-521-SHA-512
let n = JWSHeader(algorithm: algorithm)
`)
	check(t, "coin.swift", "import P256K\nlet k = try P256K.Signing.PrivateKey() // want: ECDSA-secp256k1\nlet s = P256K.Schnorr.PrivateKey() // want: Schnorr\n")
	check(t, "old.swift", "import secp256k1\nlet k = try secp256k1.Signing.PrivateKey() // want: ECDSA-secp256k1\n")
}

// The functions of C and the names of Security, from Swift.
func TestSwiftSystem(t *testing.T) {
	check(t, "a.swift", `
import CommonCrypto
import Security
CC_SHA256(b, CC_LONG(n), &h) // want: SHA-256
CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), k, kn, d, dn, &m) // want: HMAC-SHA-1
CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode), k, n, nil, d, dn, &o, on, &moved) // want: AES-ECB
let a: [String: Any] = [
  kSecAttrKeyType as String: kSecAttrKeyTypeRSA, // want: RSA-2048
  kSecAttrKeySizeInBits as String: 2048,
]
let b: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256] // want: EC-P-256
SecKeyCreateSignature(k, .rsaSignatureMessagePKCS1v15SHA1, d, &e) // want: RSA-PKCS1-1.5-SHA-1
let alg: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256 // want: ECDSA, SHA-256
let alg2 = SecKeyAlgorithm.rsaEncryptionOAEPSHA256AESGCM // want: AES-GCM, RSA-OAEP-SHA-256
config.tlsMinimumSupportedProtocolVersion = .TLSv10 // want: TLS 1.0
config.tlsMinimumSupportedProtocol = .tlsProtocol12 // want: TLS 1.2
sec_protocol_options_set_min_tls_protocol_version(o, .TLSv13) // want: TLS 1.3
let user_name = a_function(x)
`)
	check(t, "server.swift", `
import NIOSSL
var c = TLSConfiguration.makeServerConfiguration(certificateChain: x, privateKey: k)
c.minimumTLSVersion = .tlsv11 // want: TLS 1.1
c.cipherSuiteValues = [.TLS_RSA_WITH_AES_128_CBC_SHA] // want: AES-128-CBC, HMAC-SHA-1, RSA-PKCS1-1.5
`)
}

func TestObjectiveC(t *testing.T) {
	check(t, "Vault.m", `
#import <CommonCrypto/CommonCrypto.h>
@implementation Vault
- (NSData *)hash:(NSData *)d {
  CC_MD5(d.bytes, (CC_LONG)d.length, out); // want: MD5
  CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionPKCS7Padding, k, n, iv, b, m, o, l, &z); // want: DES
  NSDictionary *a = @{(id)kSecAttrKeyType: (id)kSecAttrKeyTypeRSA, (id)kSecAttrKeySizeInBits: @1024}; // want: RSA-1024
  SecKeyAlgorithm x = kSecKeyAlgorithmRSASignatureMessagePSSSHA256; // want: RSA-PSS-SHA-256
  config.TLSMinimumSupportedProtocol = kTLSProtocol1; // want: TLS 1.0
  config.TLSMinimumSupportedProtocolVersion = tls_protocol_version_TLSv12; // want: TLS 1.2
  NSString *s = @"CC_SHA1(x)";
  [JWT encodePayload:p withSecret:s algorithm:JWTAlgorithmNameHS256]; // want: HMAC-SHA-256
}
@end
`)
	check(t, "a.mm", "#include <openssl/evp.h>\nvoid f() { EVP_sha512(); } // want: SHA-512\n")
	// MATLAB
	check(t, "solve.m", "function y = solve(x)\n% CC_MD5(x)\ny = CC_MD5(x, 2);\nend\n")
}

func TestDart(t *testing.T) {
	check(t, "lib/vault.dart", `
import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as enc;
import 'package:cryptography/cryptography.dart' show AesGcm, Hkdf, Hmac;
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' hide Key;
import 'src/hash.dart';
final d = sha256.convert(utf8.encode(x)); // want: SHA-256
final s = 'digest ${md5.convert(x)} of $name'; // want: MD5
final u = "a ${m['k']} \$ {sha1}"; final v = sha512.convert(x); // want: SHA-512
final r = r'\d$'; final q = sha1.convert(x); // want: SHA-1
final t = '''
sha256.convert ${sha384.convert(x)} want: SHA-384
''';
final h = Hmac(sha256, key); // want: HMAC, SHA-256
final e = enc.Encrypter(enc.AES(key, mode: enc.AESMode.cbc)); // want: AES-CBC
final f = enc.Fernet(key); // want: AES-128-CBC, HMAC-SHA-256
final g = AesGcm.with256bits(); // want: AES-256-GCM
final k = Hkdf(hmac: Hmac.sha256(), outputLength: 32); // want: HKDF-SHA-256, HMAC-SHA-256
jwt.sign(RSAPrivateKey(pem), algorithm: JWTAlgorithm.RS256); // want: RSA, RSA-PKCS1-1.5-SHA-256
save(md5: x, sha1: y);
class sha256 {}
print(this.sha256); // sha1
context.minimumTlsProtocolVersion = TlsProtocolVersion.tls1_3;
`)
	check(t, "a.dart", "import 'hash.dart';\nfinal d = sha256.convert(x);\nfinal e = AES(key);\n")
	check(t, "io.dart", "import 'dart:io';\nc.minimumTlsProtocolVersion = TlsProtocolVersion.tls1_3; // want: TLS 1.3\n")
}

func TestDartLibraries(t *testing.T) {
	check(t, "a.dart", `
import "package:pointycastle/export.dart";
final c = GCMBlockCipher(AESEngine()); // want: AES-GCM
final p = PaddedBlockCipherImpl(PKCS7Padding(), CBCBlockCipher(DESedeEngine())); // want: 3DES-CBC
final k = PBKDF2KeyDerivator(HMac(SHA256Digest(), 64)); // want: HMAC-SHA-256, PBKDF2-HMAC-SHA-256, SHA-256
final s = Signer('SHA-256/RSA'); // want: RSA-PKCS1-1.5, SHA-256
final t = Signer("SHA-1/DET-ECDSA"); // want: ECDSA, SHA-1
final b = PaddedBlockCipher('AES/CBC/PKCS7'); // want: AES-CBC
final i = BlockCipher('AES/SIC'); // want: AES-CTR
final d = KeyDerivator('SHA-1/HMAC/PBKDF2'); // want: PBKDF2-HMAC-SHA-1
final m = Mac('SHA-512/HMAC'); // want: HMAC-SHA-512
final n = Mac('AES/CMAC'); // want: AES-CMAC
final x = StreamCipher('ChaCha7539/20'); // want: ChaCha20
final a = AsymmetricBlockCipher('RSA/OAEP'); // want: RSA-OAEP
final g = RSAKeyGenerator()..init(ParametersWithRandom(RSAKeyGeneratorParameters(e, 2048, 64), r)); // want: RSA, RSA-2048
final o = ECDomainParameters('secp256k1'); // want: EC-secp256k1
final z = Digest(name); // want: MessageDigest chosen at run time
`)
	check(t, "b.dart", `
import 'package:sodium/sodium.dart';
import 'package:flutter_sodium/flutter_sodium.dart';
import 'package:webcrypto/webcrypto.dart';
final c = sodium.crypto.secretBox.easy(message: m, nonce: n, key: k); // want: XSalsa20-Poly1305
final p = await PasswordHash.hashStringStorage(x); // want: Argon2
final q = Sodium.cryptoSecretboxEasy(m, n, k); // want: XSalsa20-Poly1305
final w = await AesGcmSecretKey.generateKey(256); // want: AES-256-GCM
final h = await Hash.sha256.digestBytes(d); // want: SHA-256
`)
}

func TestElixir(t *testing.T) {
	check(t, "lib/vault.ex", `
defmodule App.Vault do
  @moduledoc """
  Uses :crypto.hash(:md5, x) # not here
  """
  alias JOSE.{JWK, JWS}
  alias Plug.Crypto.KeyGenerator
  alias App.Bcrypt
  alias Joken.Signer, as: S
  @cipher :aes_256_gcm
  @digest "sha512"

  def hash(x), do: :crypto.hash(:sha256, x) # want: SHA-256
  def valid?(x), do: "#{Base.encode16(:crypto.hash(:md5, x))} \" :crypto.hash(:sha, x)" # want: MD5
  def char, do: ?" ; def next(x), do: :crypto.hash(:sha, x) # want: SHA-1
  def mac(k, x), do: :crypto.mac(:hmac, :sha512, k, x) # want: HMAC-SHA-512
  def cmac(k, x), do: :crypto.mac(:cmac, :aes_128_cbc, k, x) # want: AES-CMAC
  def poly(k, x), do: :crypto.mac(:poly1305, k, x) # want: Poly1305
  defp seal(k, iv, x) do
    :crypto.crypto_one_time_aead(@cipher, k, iv, x, "", true) # want: AES-256-GCM
  end
  def digest(x), do: :crypto.hash(@digest, x) # want: SHA-512
  def any(kind, x), do: :crypto.hash(kind, x) # want: MessageDigest chosen at run time
  def keys do
    :crypto.generate_key(:ecdh, :secp256r1) # want: ECDH-P-256
    :crypto.generate_key(:rsa, {1024, 65537}) # want: RSA-1024
    :public_key.generate_key({:rsa, 2048, 65537}) # want: RSA-2048
    :public_key.generate_key({:namedCurve, :secp384r1}) # want: EC-P-384
    :public_key.sign(x, :sha, key) # want: SHA-1
    :crypto.sign(:eddsa, :none, x, [k, :ed25519]) # want: Ed25519
    :crypto.sign(:ecdsa, :sha384, x, [k, :secp384r1]) # want: ECDSA-P-384, SHA-384
    JWK.generate_key({:ec, "P-521"}) # want: EC-P-521
    JWS.sign(jwk, x, %{"alg" => "PS256"}) # want: RSA-PSS-SHA-256
    S.create("HS384", secret) # want: HMAC-SHA-384
    secret |> KeyGenerator.generate(salt, digest: :sha) # want: PBKDF2-HMAC-SHA-1
    x |> :crypto.hash_update(y)
    Bcrypt.hash(x)
    Argon2.hash_pwd_salt(password) # want: Argon2
    ExPublicKey.generate_key!(4096) # want: RSA-4096
    :enacl.secretbox(m, n, k) # want: XSalsa20-Poly1305
  end
  def first(x), do: (:sha384 |> :crypto.hash(x)) # want: SHA-384
  def sigils, do: {~r/:crypto.hash(:md5, "/, ~s|:crypto.hash(:md5, x)|, ~w(md5 sha)a, :"quoted atom"} # want: MD5, SHA-1
  def after_sigils(x), do: :crypto.hash(:sha224, x) # want: SHA-224
end
`)
	check(t, "config/prod.exs", `
import Config
config :app, App.Endpoint, https: [versions: [:"tlsv1.2", :tlsv1], ciphers: ["ECDHE-RSA-AES128-GCM-SHA256"]] # want: AES-128-GCM, ECDH, RSA-PKCS1-1.5, SHA-256, TLS 1.0, TLS 1.2
config :app, App.Vault, ciphers: [default: {Cloak.Ciphers.AES.GCM, tag: "V1", key: k}] # want: AES-256-GCM
`)
}

// Strings that contain each other, closed or not, must neither stop the detector nor exhaust it.
func TestNestedStrings(t *testing.T) {
	for name, part := range map[string]string{"a.swift": `"\(`, "a.dart": `"${`, "a.ex": `"#{`, "b.dart": `'''${`} {
		detect(t, name, strings.Repeat(part, 200000))
		detect(t, name, strings.Repeat(part+"\n", 20000)+strings.Repeat(`)"}`, 20000))
	}
	for _, src := range []string{":", "~", "?", "~r", "~w(", ":\"", "?\\", "a?", "@x", "alias A.{", "x |> f(", "~s\"\"\"", "%{", "\"\\"} {
		detect(t, "a.ex", src)
	}
	for _, src := range []string{"import", "import struct", ".", "#\"", "\"\\", "f(.a(", "let x = .a(", "import 'package:"} {
		detect(t, "a.swift", src)
		detect(t, "a.dart", src)
	}
}

func TestMobileOwn(t *testing.T) {
	for name, src := range map[string]string{
		"a.swift": `public final class ChaCha20: StreamCipher { // want: ChaCha20
    let rounds = 20
}
struct Salsa20Engine { let k: Int } // want: Salsa20
class SHA256 {}
struct AESSettings { let size: Int }
`,
		"b.dart": `import 'package:cryptography/dart.dart';
final s = DartEd25519(); // want: Ed25519
class Twofish extends BlockCipher { final int x = 1; } // want: Twofish
class Ed25519Key { final int x = 1; }
`,
		"c.dart": `import "package:flutter_sodium/flutter_sodium.dart";
class XChaCha20Poly1305 { final a = 1; final t = Sodium.cryptoSecretstreamXchacha20poly1305Push(s, m, null, 0); } // want: XChaCha20-Poly1305
`,
		"d.dart": `import 'package:argon2_ffi_base/argon2_ffi_base.dart';
Uint8List f(Argon2Arguments args) => x; // want: Argon2
`,
	} {
		check(t, name, src)
	}
}
