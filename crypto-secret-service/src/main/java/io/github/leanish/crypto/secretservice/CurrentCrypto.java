/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.time.Clock;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import io.github.leanish.crypto.Crypto;
import io.github.leanish.crypto.KeyConfigurationException;
import io.github.leanish.crypto.Keyset;
import io.github.leanish.secretservice.RawSecret;

/** The {@link Crypto} of the last valid keyset. */
final class CurrentCrypto {

    private static final Logger LOGGER = System.getLogger(SecretCrypto.class.getName());

    private final String keysetProperty;
    private final Clock clock;
    private final CompletableFuture<Void> firstOutcome = new CompletableFuture<>();
    private volatile State state = new State(Optional.empty(), Optional.empty());

    CurrentCrypto(String keysetProperty, Clock clock) {
        this.keysetProperty = keysetProperty;
        this.clock = clock;
    }

    /**
     * Uses this keyset from now on, unless it is invalid. The executor calls this for each keyset it adopts, one at a time,
     * and lets operations that use the first one start before this ends.
     */
    void replaceWith(RawSecret keyset) {
        try {
            state = new State(Optional.of(Crypto.of(Keyset.fromJson(keyset.value()), clock)), Optional.empty());
        } catch (KeyConfigurationException | IllegalStateException e) {
            state = new State(state.crypto(), Optional.of(e));
            LOGGER.log(Level.WARNING, "Not using the new value of " + keysetProperty + ". " + e.getMessage());
        } finally {
            firstOutcome.complete(null);
        }
    }

    /**
     * The one to use now. The first time, it waits for the keyset being read.
     *
     * @throws KeyConfigurationException when there hasn't been a valid keyset
     * @throws IllegalStateException when the Java runtime's cryptography doesn't work
     */
    Crypto get() {
        firstOutcome.join();
        State now = state;
        return now.crypto().orElseThrow(() -> now.rejection().orElseGet(
                () -> new IllegalStateException("Reading the keyset ended in an error")));
    }

    /** Why the last keyset wasn't used, if it wasn't. */
    Optional<RuntimeException> lastRejection() {
        return state.rejection();
    }

    private record State(Optional<Crypto> crypto, Optional<RuntimeException> rejection) { }
}
