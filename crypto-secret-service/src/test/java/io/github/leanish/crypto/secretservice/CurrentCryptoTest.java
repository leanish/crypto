/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.time.Clock;
import java.util.concurrent.FutureTask;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.leanish.crypto.Crypto;
import io.github.leanish.crypto.Keyset;
import io.github.leanish.secretservice.RawSecret;

class CurrentCryptoTest {

    private final CurrentCrypto current = new CurrentCrypto("crypto.keyset", Clock.systemUTC());

    @Test
    @Timeout(30)
    void makesTheFirstOperationsWaitForTheKeyset() throws Exception {
        FutureTask<Crypto> operation = new FutureTask<>(current::get);
        Thread thread = new Thread(operation);
        thread.start();
        while (thread.getState() != Thread.State.WAITING) {
            Thread.onSpinWait();
        }

        current.replaceWith(new RawSecret(Keyset.generateJson()));

        assertThat(operation.get()).isSameAs(current.get());
    }

    @Test
    @Timeout(30)
    @SuppressWarnings("NullAway") // stands for an error while the first keyset is being read
    void doesNotMakeOperationsWaitForeverAfterAnError() {
        assertThatNullPointerException().isThrownBy(() -> current.replaceWith(null));

        assertThatIllegalStateException().isThrownBy(current::get).withMessageContaining("ended in an error");
    }
}
