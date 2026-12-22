/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.function.Supplier;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES-256-GCM as the Java runtime has it, with a random nonce for each encryption. */
final class JcaCipherEngine implements CipherEngine {

    private final Supplier<byte[]> nonces;
    private final CipherFactory ciphers;

    JcaCipherEngine(Supplier<byte[]> nonces, CipherFactory ciphers) {
        this.nonces = nonces;
        this.ciphers = ciphers;
    }

    static JcaCipherEngine create() {
        SecureRandom random = newRandom();
        return new JcaCipherEngine(() -> {
            byte[] nonce = new byte[Token.NONCE_BYTES];
            random.nextBytes(nonce);
            return nonce;
        }, () -> Cipher.getInstance("AES/GCM/NoPadding"));
    }

    private static SecureRandom newRandom() {
        try {
            return new SecureRandom();
        } catch (RuntimeException e) {
            throw new IllegalStateException("This Java runtime can't make random numbers: " + e.getClass().getName());
        }
    }

    @Override
    public KeyCipher forKey(byte[] material) {
        return new JcaKeyCipher(new SecretKeySpec(material, "AES"));
    }

    /** Creates a cipher for each use, because they aren't safe for concurrent use. */
    interface CipherFactory {

        Cipher create() throws GeneralSecurityException;
    }

    private final class JcaKeyCipher implements KeyCipher {

        private final SecretKey key;

        JcaKeyCipher(SecretKey key) {
            this.key = key;
        }

        @Override
        public byte[] seal(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
            byte[] nonce = nonces.get();
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, nonce, associatedData);
            byte[] body = new byte[nonce.length + plaintext.length + Token.TAG_BYTES];
            System.arraycopy(nonce, 0, body, 0, nonce.length);
            cipher.doFinal(plaintext, 0, plaintext.length, body, nonce.length);
            return body;
        }

        @Override
        public byte[] open(byte[] body, byte[] associatedData)
                throws GeneralSecurityException, AuthenticationFailedException {
            Cipher cipher = cipher(Cipher.DECRYPT_MODE, body, associatedData);
            try {
                return cipher.doFinal(body, Token.NONCE_BYTES, body.length - Token.NONCE_BYTES);
            } catch (AEADBadTagException e) {
                throw new AuthenticationFailedException();
            }
        }

        /** A cipher whose nonce is at the start of the array. */
        private Cipher cipher(int mode, byte[] nonce, byte[] associatedData) throws GeneralSecurityException {
            Cipher cipher = ciphers.create();
            cipher.init(mode, key, new GCMParameterSpec(Byte.SIZE * Token.TAG_BYTES, nonce, 0, Token.NONCE_BYTES));
            cipher.updateAAD(associatedData);
            return cipher;
        }
    }
}
