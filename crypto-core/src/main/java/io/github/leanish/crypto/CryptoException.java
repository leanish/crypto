/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/** What this library raises for a keyset or a token it can't use. Each subclass is one condition with one response. */
public abstract class CryptoException extends RuntimeException {

    CryptoException(String message) {
        super(message);
    }
}
