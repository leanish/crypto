/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.security.MessageDigestSpi;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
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
        FutureTask<Crypto> operation = new FutureTask<>(() -> current.get().crypto());
        Thread thread = new Thread(operation);
        thread.start();
        while (thread.getState() != Thread.State.WAITING) {
            Thread.onSpinWait();
        }

        current.replaceWith(new RawSecret(Keyset.generateJson()));

        assertThat(operation.get()).isSameAs(current.get().crypto());
    }

    @Test
    void reportsAJavaRuntimeThatDoesNotWork() {
        Security.insertProviderAt(new FailingProvider(), 1);
        try {
            current.replaceWith(new RawSecret(Keyset.generateJson()));
        } finally {
            Security.removeProvider(FailingProvider.NAME);
        }

        Throwable first = catchThrowable(current::get);
        assertThat(first).isInstanceOf(IllegalStateException.class).hasMessageContaining("SHA-256");
        assertThatIllegalStateException().isThrownBy(current::get).withMessage(first.getMessage()).isNotSameAs(first);
    }

    @Test
    @Timeout(30)
    @SuppressWarnings("NullAway") // stands for an error while the first keyset is being read
    void doesNotMakeOperationsWaitForeverAfterAnError() {
        assertThatNullPointerException().isThrownBy(() -> current.replaceWith(null));

        assertThatIllegalStateException().isThrownBy(current::get).withMessageContaining("ended in an error");
    }

    private static final class FailingProvider extends Provider {

        private static final String NAME = "Failing";
        private static final long serialVersionUID = 1L;

        FailingProvider() {
            super(NAME, "1", "Fails to make digests");
            put("MessageDigest.SHA-256", FailingDigest.class.getName());
        }
    }

    public static final class FailingDigest extends MessageDigestSpi {

        @Override
        protected void engineUpdate(byte input) { }

        @Override
        protected void engineUpdate(byte[] input, int offset, int length) { }

        @Override
        protected byte[] engineDigest() {
            throw new ProviderException("no digests");
        }

        @Override
        protected void engineReset() { }
    }
}
