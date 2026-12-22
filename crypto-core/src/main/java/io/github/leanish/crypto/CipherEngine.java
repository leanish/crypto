/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.GeneralSecurityException;

/** An implementation of AES-256-GCM. */
interface CipherEngine {

    /** Prepares to use one key. */
    KeyCipher forKey(byte[] material) throws GeneralSecurityException;
}
