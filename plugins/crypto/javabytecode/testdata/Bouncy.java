package com.acme;

import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;

/** Uses the lightweight API of Bouncy Castle. */
public class Bouncy {
    Object cipher() {
        return GCMBlockCipher.newInstance(AESEngine.newInstance());
    }

    Object digest() {
        return new RIPEMD160Digest();
    }
}
