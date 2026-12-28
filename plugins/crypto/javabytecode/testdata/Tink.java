// javac --release 17 for Tink.class, --release 8 for Tink8.class (strings are joined in
// another way), with stubs of the classes of Tink.
package com.acme;

import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.subtle.Ed25519Sign;
import com.google.crypto.tink.subtle.X25519;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import java.security.Signature;

class Tink {
    Object create(byte[] key) { return new Ed25519Sign(key); }
    byte[] call(byte[] a, byte[] b) { return X25519.computeSharedSecret(a, b); }
    Object template() { return KeyTemplates.get("AES256_GCM"); }
    Object field() { return PredefinedAeadParameters.XCHACHA20_POLY1305; }

    Object suffix(String hash) throws Exception { return SecretKeyFactory.getInstance("PBKDF2With" + hash); }
    Object middle(int bits) throws Exception { return Signature.getInstance("SHA" + bits + "withRSA"); }
    Object mode(String mode) throws Exception { return Cipher.getInstance("AES/" + mode + "/NoPadding"); }
    Object unknown(String a, long b) throws Exception { return Mac.getInstance(a + b); }
    Object known() throws Exception { String h = "Hmac"; return Mac.getInstance(h + "SHA256"); }
    Object builder(char c) throws Exception {
        StringBuilder b = new StringBuilder("Hmac");
        if (b.length() > 3) b.append("SHA").append(c).setLength(8);
        return Mac.getInstance(b.toString());
    }
}
