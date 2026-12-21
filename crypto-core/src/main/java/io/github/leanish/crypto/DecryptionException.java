/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/**
 * The token isn't authentic: it was altered, or it was made with another key, for another purpose, or as text instead of
 * bytes or the reverse. Nothing says which. Never use the token as if it were plaintext.
 */
public final class DecryptionException extends CryptoException {

    DecryptionException(String message) {
        super(message);
    }
}
