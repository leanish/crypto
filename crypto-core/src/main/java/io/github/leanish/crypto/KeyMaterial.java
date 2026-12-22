/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.Arrays;
import java.util.Optional;

/** The 32 secret bytes of a key. */
final class KeyMaterial {

    static final int LENGTH = 32;

    private final byte[] bytes;

    private KeyMaterial(byte[] bytes) {
        this.bytes = bytes;
    }

    /** Empty when the text isn't 32 bytes in Base64URL. */
    static Optional<KeyMaterial> parse(String base64Url) {
        return Base64Url.decode(base64Url).filter(bytes -> bytes.length == LENGTH).map(KeyMaterial::new);
    }

    byte[] bytes() {
        return bytes.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof KeyMaterial material && Arrays.equals(bytes, material.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "***";
    }
}
