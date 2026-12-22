/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.Objects;

/**
 * The keyset is invalid, has no key that can encrypt now, or has no key for identifiers when one is asked for. Somebody
 * has to fix the keyset.
 */
public final class KeyConfigurationException extends CryptoException {

    KeyConfigurationException(String message) {
        super(message);
    }

    /** A new exception about the same problem, for code that reports it to several callers: each could add to a shared one. */
    public KeyConfigurationException again() {
        return new KeyConfigurationException(Objects.requireNonNull(getMessage()));
    }
}
