/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Writes keysets with random keys. */
final class KeysetGenerator {

    private static final String ID_CHARACTERS = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static final int ID_LENGTH = 8;

    private final SecureRandom random;

    KeysetGenerator(SecureRandom random) {
        this.random = random;
    }

    String generate(Instant now) {
        String encryptionId = randomId();
        String encryptionMaterial = randomMaterial();
        String idsId = different(this::randomId, encryptionId);
        String idsMaterial = different(this::randomMaterial, encryptionMaterial);
        return """
                {
                  "version": 1,
                  "encryption": { "keys": {
                      "%s": { "material": "%s", "primaryFrom": "%s" } } },
                  "ids": { "primary": "%s", "keys": { "%s": "%s" } }
                }
                """.formatted(encryptionId, encryptionMaterial, now, idsId, idsId, idsMaterial);
    }

    private static String different(Supplier<String> values, String from) {
        return Stream.generate(values).filter(Predicate.not(from::equals)).findFirst().orElseThrow();
    }

    private String randomId() {
        return random.ints(ID_LENGTH, 0, ID_CHARACTERS.length())
                .mapToObj(index -> ID_CHARACTERS.substring(index, index + 1))
                .collect(Collectors.joining());
    }

    private String randomMaterial() {
        byte[] bytes = new byte[KeyMaterial.LENGTH];
        random.nextBytes(bytes);
        return Base64Url.encode(bytes);
    }
}
