/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/**
 * The keyset is invalid, has no key that can encrypt now, or has no key for identifiers when one is asked for. Somebody
 * has to fix the keyset.
 */
public final class KeyConfigurationException extends CryptoException {

    KeyConfigurationException(String message) {
        super(message);
    }
}
