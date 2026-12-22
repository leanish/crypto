/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/** The key that identifiers are derived with. */
record IdKey(String id, KeyMaterial material) { }
