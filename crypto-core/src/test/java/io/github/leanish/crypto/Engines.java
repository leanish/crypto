/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.Cipher;

/** Cipher engines for tests. */
final class Engines {

    private Engines() { }

    /** The library's engine with always the same nonce, which is unsafe anywhere else. */
    static CipherEngine withNonce(byte[] nonce) {
        return new JcaCipherEngine(nonce::clone, () -> Cipher.getInstance("AES/GCM/NoPadding"));
    }

    /** An engine that works for the self-test, whose key starts with 0 and 1, and does this with any other key. */
    static CipherEngine failingAfterTheSelfTest(KeyCipher afterwards) {
        CipherEngine working = JcaCipherEngine.create();
        return material -> isSelfTest(material) ? working.forKey(material) : afterwards;
    }

    static boolean isSelfTest(byte[] material) {
        return Arrays.equals(material, 0, 2, new byte[] {0, 1}, 0, 2);
    }

    /** A cipher that only fails. */
    static KeyCipher failingWith(GeneralSecurityException failure) {
        return new KeyCipher() {
            @Override
            public byte[] seal(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
                throw failure;
            }

            @Override
            public byte[] open(byte[] body, byte[] associatedData) throws GeneralSecurityException {
                throw failure;
            }
        };
    }
}
