/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * SHA-256 digests, for identifiers of random values such as session tokens. Anyone can find guessable data, such as an
 * email address, from its digest: use an {@link IdGenerator} for that.
 */
public final class Digests {

    private Digests() { }

    /**
     * The digest of the text's UTF-8 encoding, as 43 characters of Base64URL without padding.
     *
     * @throws IllegalArgumentException when the text has an unpaired surrogate
     */
    public static String sha256(String text) {
        return Base64Url.encode(sha256(Utf8.encode(text)));
    }

    /** The 32 bytes of the digest. */
    public static byte[] sha256(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException | RuntimeException e) {
            // Names the class only: there is no telling what a provider's exception quotes.
            throw new IllegalStateException("This Java runtime can't use SHA-256: " + e.getClass().getName());
        }
    }
}
