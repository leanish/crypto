/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** The keys in use, read from a JSON document. Immutable. */
public final class Keyset {

    private final List<EncryptionKey> newestFirst;
    private final Optional<IdKey> idKey;

    Keyset(List<EncryptionKey> encryptionKeys, Optional<IdKey> idKey) {
        this.newestFirst = encryptionKeys.stream()
                .sorted(Comparator.comparing(EncryptionKey::primaryFrom).reversed())
                .toList();
        this.idKey = idKey;
    }

    /**
     * Reads a keyset. It doesn't need to have a key that can encrypt already.
     *
     * @throws KeyConfigurationException when the document isn't exactly as documented
     */
    public static Keyset fromJson(String json) {
        return KeysetParser.parse(Objects.requireNonNull(json, "json"));
    }

    /**
     * Writes a new keyset with one key to encrypt, from now on, and one to derive identifiers. To rotate, don't replace the
     * document: add a key from a new one to the existing document.
     *
     * @throws IllegalStateException when the Java runtime can't make random numbers
     */
    public static String generateJson() {
        try {
            return new KeysetGenerator(new SecureRandom()).generate(Instant.now());
        } catch (RuntimeException e) {
            throw ProviderFailure.of("SecureRandom", e);
        }
    }

    /** The keys to encrypt with, starting with the one that takes over last. */
    List<EncryptionKey> newestFirst() {
        return newestFirst;
    }

    Optional<IdKey> idKey() {
        return idKey;
    }

    /** Shows only the ids of the keys. */
    @Override
    public String toString() {
        return "Keyset[encryption=" + newestFirst.stream().map(EncryptionKey::id).toList()
                + ", ids=" + idKey.stream().map(IdKey::id).toList() + "]";
    }
}
