/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/**
 * The token names a key that isn't in the keyset: it was removed, it was added after the keyset was loaded, or the token
 * is made up. Loading the current keyset may solve it.
 */
public final class UnknownKeyException extends CryptoException {

    UnknownKeyException(String message) {
        super(message);
    }
}
