/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.regex.Pattern;

/** The syntax of key ids. */
final class KeyIds {

    static final int MAX_LENGTH = 16;

    private static final Pattern VALID = Pattern.compile("[a-z0-9]{1," + MAX_LENGTH + "}");

    private KeyIds() { }

    static boolean isValid(String id) {
        return VALID.matcher(id).matches();
    }
}
