/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.GeneralSecurityException;

/** Encrypts and decrypts with one key. Safe for concurrent use. */
interface KeyCipher {

    /** Returns a new nonce, the ciphertext and the tag, in that order. */
    byte[] seal(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException;

    /**
     * Reverses {@link #seal}.
     *
     * @throws AuthenticationFailedException when the tag is wrong, and only then
     */
    byte[] open(byte[] body, byte[] associatedData) throws GeneralSecurityException, AuthenticationFailedException;
}
