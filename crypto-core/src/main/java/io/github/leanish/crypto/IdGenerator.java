/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/**
 * Derives identifiers from data with a secret key, so that whoever has an identifier but not the key can't find the data by
 * trying likely values. Safe for concurrent use.
 *
 * <p>Identifiers show which values are equal, and whoever can get them for values of their choice can compare.
 */
public interface IdGenerator {

    /**
     * The identifier of these parts, always the same 43 characters. {@code of("12", "3")} and {@code of("1", "23")}
     * differ.
     *
     * @throws IllegalArgumentException when there are no parts, or one has an unpaired surrogate
     */
    String of(String... parts);
}
