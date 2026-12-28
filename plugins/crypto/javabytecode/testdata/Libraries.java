// javac --release 17, with the jars of java-jwt 4, nimbus-jose-jwt 10, jose4j 0.9, jasypt 1.9,
// jbcrypt 0.4, commons-codec 1, lazysodium-java 5 and Bouncy Castle 1.
package com.acme;

import com.auth0.jwt.algorithms.Algorithm;
import com.goterl.lazysodium.LazySodiumJava;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSASigner;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;
import org.bouncycastle.crypto.engines.Zuc128Engine;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.mindrot.jbcrypt.BCrypt;

class Libraries {
    private static final String DIGEST = "SHA-384";

    Object constant() { return JWSAlgorithm.ES512; }
    Object method(byte[] key) { return Algorithm.HMAC256(key); }
    Object create(java.security.interfaces.ECPrivateKey k) throws Exception { return new ECDSASigner(k); }
    Object named() { return new DigestUtils(DIGEST).digestAsHex("x"); }
    Object member() { return DigestUtils.sha512Hex("x"); }
    Object other(java.security.MessageDigest d) { return new DigestUtils(d); }
    Object enumeration(byte[] k) { return new HmacUtils(HmacAlgorithms.HMAC_SHA_224, k); }
    void argument(JsonWebSignature jws) { jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_PSS_USING_SHA512); }
    void runtime(JsonWebSignature jws, String name) { jws.setAlgorithmHeaderValue(name); }
    void wrapped(JsonWebSignature jws) { wrapper(jws, "ES256"); }
    private void wrapper(JsonWebSignature jws, String name) { jws.setAlgorithmHeaderValue(name); }
    void password() {
        StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
        e.setAlgorithm("PBEWithMD5AndTripleDES");
    }
    String hash(String p) { return BCrypt.hashpw(p, "salt"); }
    boolean sodium(LazySodiumJava s, byte[] m, byte[] c, byte[] n, byte[] k) { return s.cryptoSecretBoxEasy(c, m, m.length, n, k); }
    Object bouncy() { return new Zuc128Engine(); }
    int cases(HmacAlgorithms a) {
        switch (a) {
            case HMAC_MD5: return 1;
            default: return 2;
        }
    }
}
