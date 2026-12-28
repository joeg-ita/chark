package sourcecode

import (
	"testing"
)

func TestJavaLibraries(t *testing.T) {
	check(t, "src/Tokens.java", `package com.acme;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import io.jsonwebtoken.Jwts;
import org.jose4j.jws.JsonWebSignature;
import static org.jose4j.jws.AlgorithmIdentifiers.RSA_PSS_USING_SHA256;
import static org.apache.commons.codec.digest.DigestUtils.*;
import org.mindrot.jbcrypt.BCrypt;
import com.lambdaworks.crypto.SCryptUtil;
import org.jasypt.util.text.BasicTextEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import dev.paseto.jpaseto.Pasetos;
import org.whispersystems.curve25519.Curve25519;
import org.openquantumsafe.KeyEncapsulation;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;
import com.acme.other.Hashing;
class Tokens {
    private final BasicTextEncryptor field;
    Algorithm a = Algorithm.HMAC256(secret); // want: HMAC-SHA-256
    JWSHeader h = new JWSHeader(JWSAlgorithm.ES384); // want: ECDSA-P-384-SHA-384
    JWEHeader e = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM); // want: RSA-OAEP-SHA-256, AES-256-GCM
    void sign(BCrypt type, JWSAlgorithm b) {
        new RSASSASigner(key); // want: RSA
        Jwts.builder().signWith(key, Jwts.SIG.PS512); // want: RSA-PSS-SHA-512
        Jwts.builder().encryptWith(key, Jwts.ENC.A128CBC_HS256); // want: AES-128-CBC
        JsonWebSignature jws = new JsonWebSignature();
        jws.setAlgorithmHeaderValue("RS384"); // want: RSA-PKCS1-1.5-SHA-384
        jws.setAlgorithmHeaderValue(RSA_PSS_USING_SHA256); // want: RSA-PSS-SHA-256
        jws.setPayload("HS256");
        sha512Hex(data); // want: SHA-512
        BCrypt.hashpw(p, BCrypt.gensalt()); // want: bcrypt
        SCryptUtil.scrypt(p, 1, 2, 3); // want: scrypt
        BasicTextEncryptor enc = new BasicTextEncryptor(); // want: DES-CBC, MD5, PBES1
        StandardPBEStringEncryptor pbe = new StandardPBEStringEncryptor();
        pbe.setAlgorithm("PBEWithHmacSHA512AndAES_256"); // want: AES-256-CBC, PBES2, SHA-512
        pbe.setAlgorithm(name); // want: Cipher chosen at run time
        Pasetos.V2.LOCAL.builder(); // want: BLAKE2b, XChaCha20-Poly1305
        Curve25519.getInstance(Curve25519.BEST).calculateAgreement(a, b);
        new KeyEncapsulation("ML-KEM-768"); // want: ML-KEM-768
        request.signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256); // want: ECDSA-SHA-256
        Hashing.murmur3_32();
        com.password4j.Password.hash(p).withArgon2();
        com.password4j.BcryptFunction.getInstance(10); // want: bcrypt
    }
}
`)
	check(t, "src/App.kt", `package com.acme
import com.auth0.jwt.algorithms.Algorithm as Alg
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import dev.whyoleg.cryptography.algorithms.*
import com.goterl.lazysodium.LazySodiumAndroid
class App(private val sodium: LazySodiumAndroid, val hash: SHA512) {
    val alg = Alg.RSA256(pub, null) // want: RSA-PKCS1-1.5-SHA-256
    val encoder: BCryptPasswordEncoder = BCryptPasswordEncoder() // want: bcrypt
    val mac = provider.get(AES.GCM) // want: AES-GCM
    val d = provider.get(SHA256).hasher() // want: SHA-256
    fun f(m: String) = sodium.cryptoSecretBoxEasy(m, n, k) // want: XSalsa20-Poly1305
    fun g(m: String) = sodium.cryptoSignDetached(m, k) // want: Ed25519
    fun h() = encoder.encode("x") // want: bcrypt
}
`)
	check(t, "src/App.scala", `package com.acme
import pdi.jwt.{JwtAlgorithm, Jwt => Token}
import com.google.common.hash.{Hashing => H, _}, org.bouncycastle.crypto.engines.AESEngine
import com.nimbusds.jose._
import org.springframework.security.crypto.{
  bcrypt,
  argon2.Argon2PasswordEncoder
}
object App {
  Token.encode(claim, key, JwtAlgorithm.HS384) // want: HMAC-SHA-384
  val x = H.sha256() // want: SHA-256
  val y = JWSAlgorithm.EdDSA // want: Ed25519
  val z = new Argon2PasswordEncoder(1, 2) // want: Argon2
}
`)
	// A name used for two types has none.
	check(t, "src/Two.java", `import org.jose4j.jws.JsonWebSignature;
import org.jasypt.digest.StandardStringDigester;
class Two {
    void a() { JsonWebSignature x = new JsonWebSignature(); x.setAlgorithmHeaderValue("RS256"); }
    void b() { StandardStringDigester x = new StandardStringDigester(); x.setAlgorithm("MD5"); }
    void c() { StandardStringDigester y = new StandardStringDigester(); y.setAlgorithm("MD5"); } // want: MD5
}
`)
}

func TestGoLibraries(t *testing.T) {
	check(t, "main.go", `package main

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"

	"aidanwoods.dev/go-paseto"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem/schemes"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	oldjwt "github.com/dgrijalva/jwt-go"
	"github.com/ethereum/go-ethereum/crypto/ecies"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/tink/go/signature"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/miekg/pkcs11"
	"github.com/minio/sha256-simd"
	"github.com/open-quantum-safe/liboqs-go/oqs"
	"github.com/pquerna/otp/totp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/russellhaering/goxmldsig"
	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tjfoc/gmsm/sm4"
	"golang.org/x/crypto/sha3"
	"golang.org/x/crypto/ssh"
	josev2 "gopkg.in/square/go-jose.v2"
	"lukechampine.com/blake3"
)

var methods = []string{"RS512", "none"}

func main() {
	jwt.NewWithClaims(jwt.SigningMethodPS256, claims) // want: RSA-PSS-SHA-256
	oldjwt.New(oldjwt.SigningMethodHS256) // want: HMAC-SHA-256
	jwt.Parse(s, f, jwt.WithValidMethods([]string{"ES256", "HS512"})) // want: ECDSA-P-256-SHA-256, HMAC-SHA-512
	jwt.Parse(s, f, jwt.WithValidMethods(methods)) // want: RSA-PKCS1-1.5-SHA-512
	jwt.GetSigningMethod(name) // want: Token algorithm chosen at run time
	if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return }
	jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: k}, nil) // want: ECDSA-P-384-SHA-384
	josev2.NewEncrypter(josev2.A128GCM, r, nil) // want: AES-128-GCM
	jwa.RS256() // want: RSA-PKCS1-1.5-SHA-256
	paseto.NewV4SymmetricKey() // want: BLAKE2b, XChaCha20
	age.GenerateX25519Identity() // want: X25519
	mldsa65.GenerateKey(nil) // want: ML-DSA-65
	schemes.ByName("ML-KEM-768") // want: ML-KEM-768
	schemes.ByName(name) // want: Algorithm chosen at run time
	hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM) // want: AES-128-GCM, HKDF-SHA-256, X25519
	signature.ECDSAP384SHA512KeyTemplate() // want: ECDSA-P-384-SHA-512
	aead.AES256GCMKeyTemplate() // want: AES-256-GCM
	sha256.Sum256(x) // want: SHA-256
	blake3.New(32, nil) // want: BLAKE3
	sha3.NewLegacyKeccak256() // want: Keccak-256
	sm4.Sm4Cbc(k, d, true) // want: SM4
	ecies.Encrypt(r, k, m, nil, nil) // want: ECIES
	totp.Validate(code, secret) // want: HMAC-SHA-1
	pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, nil) // want: AES-GCM
	crypto.GenerateKeyPair(crypto.Ed25519, 0) // want: Ed25519
	kem := oqs.KeyEncapsulation{}
	kem.Init("ML-KEM-1024", nil) // want: ML-KEM-1024
	server.Init(options)
	dsig.RSASHA1SignatureMethod.String() // want: RSA-PKCS1-1.5-SHA-1
	in := types.SigningAlgorithmSpecRsassaPssSha512 // want: RSA-PSS-SHA-512
	alg := kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65 // want: ML-DSA-65
	c := &packet.Config{DefaultCipher: packet.CipherAES256} // want: AES-256
	cfg := &tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}} // want: AES-128-CBC, ECDH, HMAC-SHA-1, RSA-PKCS1-1.5
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} // want: ML-KEM-768, X25519
	template := x509.Certificate{SignatureAlgorithm: x509.SHA256WithRSAPSS} // want: RSA-PSS-SHA-256
	conn := &ssh.Config{Ciphers: []string{"aes256-gcm@openssh.com", "3des-cbc"}, MACs: []string{ssh.HMACSHA1}} // want: 3DES-CBC, AES-256-GCM, HMAC-SHA-1
	k := ssh.InsecureKeyExchangeDH14SHA1 // want: FFDH-2048
	names := map[string]uint16{"TLS_RSA_WITH_RC4_128_SHA": tls.TLS_RSA_WITH_RC4_128_SHA}
	back := map[uint16]string{tls.TLS_RSA_WITH_RC4_128_SHA: "TLS_RSA_WITH_RC4_128_SHA"}
	limits := map[string]uint16{"low": tls.TLS_AES_256_GCM_SHA384} // want: AES-256-GCM, HKDF-SHA-384
	if key.Type() == "ssh-rsa" { return }
	return mldsa65.ErrContextTooLong
}
`)
	check(t, "std.go", "package p\nimport \"crypto\"\nvar m = map[string]crypto.Hash{\"SHA1\": crypto.SHA1} // want: SHA-1\nvar h = crypto.SHA512_256 // want: SHA-512/256\nfunc blake3() { blake3.New() }\n")
	check(t, "token.go", "package p\nimport \"github.com/o1egl/paseto\"\nfunc f() {\n\tpaseto.NewV2().Encrypt(k, t, nil) // want: XChaCha20-Poly1305\n}\n")
}
