/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/** What a token was made from. It is part of what the token authenticates, so one can't be read as the other. */
enum ContentType {
    TEXT("text"),
    BYTES("bytes");

    private final String label;

    ContentType(String label) {
        this.label = label;
    }

    String label() {
        return label;
    }
}
