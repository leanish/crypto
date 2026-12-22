/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.time.Instant;

/** A key that encrypts from an instant until a newer one takes over. */
record EncryptionKey(String id, KeyMaterial material, Instant primaryFrom) { }
