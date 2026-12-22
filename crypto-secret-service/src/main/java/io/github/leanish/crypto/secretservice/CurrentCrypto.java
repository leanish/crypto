/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.function.Supplier;

import io.github.leanish.crypto.Crypto;
import io.github.leanish.crypto.KeyConfigurationException;
import io.github.leanish.secretservice.RawSecret;

/** The {@link Crypto} of the last valid keyset. */
final class CurrentCrypto {

    private static final Logger LOGGER = System.getLogger(SecretCrypto.class.getName());

    private final String keysetProperty;
    private final Function<RawSecret, Crypto> build;
    private final CompletableFuture<Void> firstOutcome = new CompletableFuture<>();
    private volatile State state = new State(Optional.empty(), Optional.empty());

    CurrentCrypto(String keysetProperty, Function<RawSecret, Crypto> build) {
        this.keysetProperty = keysetProperty;
        this.build = build;
    }

    /**
     * Uses this keyset from now on, unless it is invalid. The executor calls this for each keyset it adopts, one at a time,
     * and lets operations that use the first one start before this ends.
     */
    void replaceWith(RawSecret keyset) {
        try {
            state = new State(Optional.of(build.apply(keyset)), Optional.empty());
        } catch (KeyConfigurationException e) {
            reject(e, e::again);
        } catch (IllegalStateException e) {
            reject(e, () -> new IllegalStateException(e.getMessage()));
        } finally {
            firstOutcome.complete(null);
        }
    }

    private void reject(RuntimeException reason, Supplier<RuntimeException> again) {
        state = new State(state.crypto(), Optional.of(again));
        LOGGER.log(Level.WARNING, "Not using the new value of " + keysetProperty + ". " + reason.getMessage());
    }

    /**
     * What to use now. The first time, it waits for the keyset being read.
     *
     * @throws KeyConfigurationException when there hasn't been a valid keyset
     * @throws IllegalStateException when the Java runtime's cryptography doesn't work
     */
    Snapshot get() {
        firstOutcome.join();
        State now = state;
        Crypto crypto = now.crypto().orElseThrow(() -> now.rejection().map(Supplier::get)
                .orElseGet(() -> new IllegalStateException("Reading the keyset ended in an error")));
        return new Snapshot(crypto, now.rejection());
    }

    /**
     * What an operation uses, read at once.
     *
     * @param rejection why this is an older keyset than the last one read, if it is, as a new exception each time
     */
    record Snapshot(Crypto crypto, Optional<Supplier<RuntimeException>> rejection) { }

    private record State(Optional<Crypto> crypto, Optional<Supplier<RuntimeException>> rejection) { }
}
