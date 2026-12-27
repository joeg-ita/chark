package com.acme;

import java.math.BigInteger;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.net.ssl.*;

/** Uses of the Java crypto API that the detector must understand. */
public class Crypto {
    private static final String CONSTANT = "SHA-512";
    private static String field = "HmacSHA384";
    private final String algorithm;

    public Crypto() {
        this.algorithm = "SHA3-256";
    }

    byte[] literal(byte[] in) throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding").doFinal(in);
    }

    byte[] defaults(byte[] in) throws Exception {
        return Cipher.getInstance("AES").doFinal(in);
    }

    byte[] withProvider(byte[] in) throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC").doFinal(in);
    }

    byte[] withNewProvider(byte[] in) throws Exception {
        return MessageDigest.getInstance("MD5", new java.security.Provider("x", "1", "y") {}).digest(in);
    }

    byte[] constant(byte[] in) throws Exception {
        return MessageDigest.getInstance(CONSTANT).digest(in);
    }

    Mac staticField() throws Exception {
        return Mac.getInstance(field);
    }

    MessageDigest instanceField() throws Exception {
        return MessageDigest.getInstance(algorithm);
    }

    Signature ternary(boolean old) throws Exception {
        return Signature.getInstance(old ? "SHA1withRSA" : "SHA256withECDSA");
    }

    Signature branches(int n) throws Exception {
        String name;
        if (n == 1) {
            name = "SHA384withRSA";
        } else {
            name = "Ed25519";
        }
        return Signature.getInstance(name);
    }

    KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072, new SecureRandom());
        return g.generateKeyPair();
    }

    KeyPair ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp384r1"));
        return g.generateKeyPair();
    }

    KeyPair rsaSpec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new RSAKeyGenParameterSpec(1024, BigInteger.valueOf(65537)));
        return g.generateKeyPair();
    }

    SecretKey aes() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    MessageDigest runtime(String name) throws Exception {
        return MessageDigest.getInstance(name + "-256");
    }

    private static MessageDigest wrapper(String unused, String name) throws Exception {
        return MessageDigest.getInstance(name);
    }

    MessageDigest wrapped() throws Exception {
        return wrapper("nothing", "SHA-384");
    }

    SSLContext tls() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    void protocols(SSLSocket s) {
        s.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1"});
        s.setEnabledCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"});
    }

    Object loop(String[] names) throws Exception {
        Object last = null;
        for (String n : names) {
            switch (n) {
                case "a": last = KeyAgreement.getInstance("X25519"); break;
                case "b": last = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); break;
                default: last = Cipher.getInstance(n);
            }
        }
        return last;
    }

    Object lambda() {
        java.util.concurrent.Callable<Object> c = () -> Mac.getInstance("HmacMD5");
        return c;
    }
}
