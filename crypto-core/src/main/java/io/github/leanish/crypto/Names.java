/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.regex.Pattern;

/** The names that code gives to purposes and domains. */
final class Names {

    private static final Pattern VALID = Pattern.compile("[a-z0-9][a-z0-9._-]{0,127}");

    private Names() { }

    static String requireValid(String name) {
        if (!VALID.matcher(name).matches()) {
            throw new IllegalArgumentException("The name doesn't match " + VALID);
        }
        return name;
    }
}
