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

// The names of the Java API that go through the code of the project.
func TestJavaNames(t *testing.T) {
	check(t, "src/CipherSupplier.java", `package com.acme;
import javax.crypto.Cipher;
class CipherSupplier {
    static final CipherSupplier CTR = new CipherSupplier("AES/CTR/NoPadding"); // want: AES-CTR
    static final CipherSupplier WRAP = new CipherSupplier("AESWrap"); // want: AES-KW
    static final String TEXT = "AES is used", PATH = "AES/files/here";
    Cipher get() { return Cipher.getInstance(name); } // want: Cipher chosen at run time
}
`)
	check(t, "src/Digests.kt", `package com.acme
class Digests(private val name: String) {
    val weak = Digests("MD5") // want: MD5
    val strong = Digests("SHA-256") // want: SHA-256
    val label = Digests("SHA of the file")
    fun get() = MessageDigest.getInstance(name) // want: MessageDigest chosen at run time
}
`)
	check(t, "src/Constants.java", `package com.acme;
class Constants {
    static final String MAC = "HmacSHA256"; // want: HMAC-SHA-256
    static final String SIGN = "SHA384withECDSA"; // want: ECDSA-SHA-384
    static final String PSS = "SHA256withRSA/PSS"; // want: RSA-PSS-SHA-256
    static final String KDF = "PBKDF2WithHmacSHA512"; // want: PBKDF2-HMAC-SHA-512
    static final String HASH = "SHA-256", KEY = "AES", DIGEST = "HmacSomething", TITLE = "PBKDF2WithoutSalt";
    boolean is(String x) {
        switch (x) { case "HmacSHA1": return false; }
        return "SHA1withRSA".equals(x) || x.equalsIgnoreCase("MD5withRSA");
    }
}
`)
	check(t, "src/Keys.java", `package com.acme;
class Keys {
    Object a = new SecretKeySpec(bytes, "AES"); // want: AES
    Object b = new SecretKeySpec(bytes, 0, 16, "HmacSHA512"); // want: HMAC-SHA-512
    Object c = new SecretKeySpec(bytes, "RAW"), d = new SecretKeySpec(bytes, name);
    Object e = AlgorithmParameters.getInstance("EC"); // want: EC
    Object f = new RSAKeyGenParameterSpec(3072, F4); // want: RSA-3072
    Object g = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1); // want: RSA-PSS
    Object h = ECNamedCurveTable.getParameterSpec("secp256k1"); // want: EC-secp256k1
}
`)
}

// The name of a cipher is often made of constants, in the code for Android.
func TestAndroid(t *testing.T) {
	check(t, "src/Vault.kt", `package com.acme
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
class Vault {
    fun key() = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore") // want: AES
    fun cipher() = Cipher.getInstance(TRANSFORMATION) // want: AES-CBC-PKCS7
    fun other() = Cipher.getInstance("$ALGORITHM/${KeyProperties.BLOCK_MODE_GCM}/NoPadding") // want: AES-GCM
    fun unknown(mode: String) = Cipher.getInstance("$ALGORITHM/$mode/NoPadding") // want: AES
    fun given(ALGORITHM: String) { Cipher.getInstance("$ALGORITHM/GCM/NoPadding") } // want: Cipher chosen at run time
    fun spec() = KeyGenParameterSpec.Builder(ALIAS, PURPOSE)
        .setDigests(KeyProperties.DIGEST_SHA256) // want: SHA-256
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS) // want: RSA-PSS
    fun prefs() = EncryptedSharedPreferences.create(context, NAME, master,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV, // want: AES-256-SIV
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM) // want: AES-256-GCM
    val master = MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build() // want: AES-256-GCM
    val factory = SupportOpenHelperFactory(password) // want: AES-256-CBC, PBKDF2
    companion object {
        private const val ALGORITHM = KeyProperties.KEY_ALGORITHM_AES // want: AES
        private const val BLOCK_MODE: String = KeyProperties.BLOCK_MODE_CBC
        private const val PADDING = KeyProperties.ENCRYPTION_PADDING_PKCS7
        private const val TRANSFORMATION = "$ALGORITHM/$BLOCK_MODE/$PADDING"
    }
}
`)
	check(t, "src/Vault.java", `package com.acme;
class Vault {
    private static final String ALG = "AES";
    private static final String FULL = ALG + "/" + "CTR" + "/NoPadding";
    Object a() { return Cipher.getInstance(FULL); } // want: AES-CTR
    Object b(String mode) { return Cipher.getInstance(ALG + mode); } // want: AES
    Object c() { return Cipher.getInstance(ALG + "/GCM/NoPadding"); } // want: AES-GCM
}
`)
}

func TestJavaMoreLibraries(t *testing.T) {
	check(t, "src/More.java", `package com.acme;
import com.yubico.webauthn.data.COSEAlgorithmIdentifier;
import com.warrenstrange.googleauth.*;
import com.itextpdf.kernel.pdf.EncryptionConstants;
import com.itextpdf.signatures.PrivateKeySignature;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.EncryptionMethod;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.bouncycastle.crypto.fips.FipsSHS;
import org.bouncycastle.crypto.fips.FipsRSA;
import org.bouncycastle.tls.ProtocolVersion;
import com.southernstorm.noise.protocol.HandshakeState;
class More {
    Object a = COSEAlgorithmIdentifier.ES256; // want: ECDSA-P-256-SHA-256
    Object b = COSEAlgorithmIdentifier.ML_DSA_65; // want: ML-DSA-65
    Object c = new GoogleAuthenticator(); // want: HMAC
    Object d = HmacHashFunction.HmacSHA512; // want: HMAC-SHA-512
    Object e = EncryptionConstants.ENCRYPTION_AES_256 | EncryptionConstants.ALLOW_PRINTING; // want: AES-256-CBC
    Object f = new PrivateKeySignature(key, "SHA-384", provider); // want: SHA-384
    Object g = AesKeyStrength.KEY_STRENGTH_256; // want: AES-256
    Object h = EncryptionMethod.ZIP_STANDARD;
    Object i = KeyPairUtils.createECKeyPair("secp384r1"); // want: EC-P-384
    Object j = FipsSHS.SHA3_256; // want: SHA3-256
    Object k = FipsRSA.WRAP_OAEP; // want: RSA-OAEP
    Object l = ProtocolVersion.TLSv13; // want: TLS 1.3
    Object m = new HandshakeState("Noise_XX_25519_AESGCM_SHA256", 1); // want: AES-256-GCM, SHA-256, X25519
    Object n = "Noise_in_the_room", o = "TLS_IS_ON";
    String[] p = {"TLS_RSA_WITH_AES_128_CBC_SHA"}; // want: AES-128-CBC, HMAC-SHA-1, RSA-PKCS1-1.5
    void q(SSLSocket s) { s.setEnabledProtocols(new String[]{"TLSv1.2"}); } // want: TLS 1.2
    String r = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", t = "http://www.w3.org/2001/XMLSchema#string"; // want: RSA-PKCS1-1.5-SHA-256
}
`)
}

// The copies of an algorithm in the project itself.
func TestJavaOwn(t *testing.T) {
	check(t, "src/Scrypt.java", `package com.acme;
public final class Scrypt { // want: scrypt
    public static byte[] scrypt(byte[] p, byte[] s, int n) { return pbkdf2(p, s, n); }
    private static byte[] pbkdf2(byte[] p, byte[] s, int n) { return p; } // want: PBKDF2
    public static byte[] getMd5(byte[] p) { return p; }
    public String md5() { return this.sum; }
    void design(int a) { a++; }
}
`)
	check(t, "src/Hashes.kt", `package com.acme
class ShaView(val a: Int) { val b = 1 }
fun sha256(x: ByteArray): ByteArray { return MessageDigest.getInstance("SHA-256").digest(x) } // want: SHA-256
class Blake2b { fun update(x: Int) { count += x } } // want: BLAKE2b
interface Md5 { fun a(): Int }
`)
}

// A class that extends one of a library, and the names of the mechanisms of SASL.
func TestJavaExtends(t *testing.T) {
	check(t, "src/A.java", `package com.acme;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
class A<T extends BCryptPasswordEncoder> { }
class B extends BCryptPasswordEncoder implements X { } // want: bcrypt
class C {
    String[] mechs = {"DIGEST-MD5"}; // want: MD5
    String scram = "SCRAM-SHA-256"; // want: HMAC-SHA-256, PBKDF2-HMAC-SHA-256
    String cram = "CRAM-MD5"; // want: HMAC-MD5
    boolean a(String m) { return m.equals("DIGEST-MD5") || "GSSAPI".equals(m); }
}
`)
}
