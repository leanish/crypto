/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.Objects;

/** Encrypts and decrypts for one purpose. */
final class PurposeEncryptor implements Encryptor {

    private final TokenCipher cipher;
    private final String purpose;

    PurposeEncryptor(TokenCipher cipher, String purpose) {
        this.cipher = cipher;
        this.purpose = purpose;
    }

    @Override
    public String encrypt(String plaintext) {
        return cipher.encrypt(Utf8.encode(plaintext, Token.MAX_PLAINTEXT_BYTES), purpose, ContentType.TEXT);
    }

    @Override
    public String decrypt(String token) {
        return Utf8.decode(cipher.decrypt(token, purpose, ContentType.TEXT))
                .orElseThrow(() -> new MalformedTokenException("The token's plaintext isn't UTF-8"));
    }

    @Override
    public String encryptBytes(byte[] plaintext) {
        Objects.requireNonNull(plaintext, "plaintext");
        if (plaintext.length > Token.MAX_PLAINTEXT_BYTES) {
            throw new IllegalArgumentException("The plaintext has more than " + Token.MAX_PLAINTEXT_BYTES + " bytes");
        }
        return cipher.encrypt(plaintext, purpose, ContentType.BYTES);
    }

    @Override
    public byte[] decryptBytes(String token) {
        return cipher.decrypt(token, purpose, ContentType.BYTES);
    }
}
