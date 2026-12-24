/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/** The input isn't a token this version can read, or its plaintext, decrypted as text, isn't UTF-8. Reject it. */
public final class MalformedTokenException extends CryptoException {

    MalformedTokenException(String message) {
        super(message);
    }
}
