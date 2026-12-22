/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.stream.Collectors;

/** Keysets for tests. The material of each key is its id's first character, 32 times. */
final class Keysets {

    /** When a key that {@link #of} gets without an instant takes over. */
    static final Instant LONG_AGO = Instant.parse("2020-01-01T00:00:00Z");

    private static final String IDS = ", \"ids\": { \"primary\": \"i\", \"keys\": { \"i\": \"" + material('i') + "\" } }";

    private Keysets() { }

    /** A keyset with a key for identifiers and these to encrypt, given as {@code id} or {@code id@primaryFrom}. */
    static Keyset of(String... encryptionKeys) {
        return Keyset.fromJson(json(encryptionKeys));
    }

    static String json(String... encryptionKeys) {
        return "{ \"version\": 1, \"encryption\": { \"keys\": { "
                + Arrays.stream(encryptionKeys).map(Keysets::encryptionKey).collect(Collectors.joining(", "))
                + " } }" + IDS + " }";
    }

    static String material(char repeated) {
        return Base64Url.encode(String.valueOf(repeated).repeat(KeyMaterial.LENGTH).getBytes(
                StandardCharsets.US_ASCII));
    }

    private static String encryptionKey(String key) {
        String[] idAndInstant = key.split("@", 2);
        return "\"" + idAndInstant[0] + "\": { \"material\": \"" + material(idAndInstant[0].charAt(0))
                + "\", \"primaryFrom\": \"" + (idAndInstant.length == 1 ? LONG_AGO : idAndInstant[1]) + "\" }";
    }
}
