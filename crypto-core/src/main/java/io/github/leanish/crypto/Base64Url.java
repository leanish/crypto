/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.Base64;
import java.util.Optional;

/** Base64URL without padding, where each sequence of bytes has exactly one text. */
final class Base64Url {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    private Base64Url() { }

    static String encode(byte[] bytes) {
        return ENCODER.encodeToString(bytes);
    }

    /** Empty when the text isn't what {@link #encode} gives for some bytes. */
    static Optional<byte[]> decode(String text) {
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        // The JDK also accepts padding, and bits after the last byte that aren't zero.
        return encode(bytes).equals(text) ? Optional.of(bytes) : Optional.empty();
    }
}
