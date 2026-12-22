/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/** What a failure of the Java runtime's cryptography becomes. */
final class ProviderFailure {

    private ProviderFailure() { }

    /** Names the failure's class only: there is no telling what a provider's exception quotes. */
    static IllegalStateException of(String algorithm, Exception failure) {
        return new IllegalStateException("This Java runtime can't use " + algorithm + ": " + failure.getClass().getName());
    }
}
