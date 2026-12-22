/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.security.MessageDigestSpi;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.leanish.crypto.Crypto;
import io.github.leanish.crypto.Keyset;
import io.github.leanish.crypto.secretservice.CurrentCrypto.Snapshot;
import io.github.leanish.secretservice.RawSecret;

class CurrentCryptoTest {

    private static final RawSecret FIRST = new RawSecret(Keyset.generateJson());
    private static final RawSecret SLOW = new RawSecret(Keyset.generateJson());

    private final CountDownLatch readingSlowly = new CountDownLatch(1);
    private final CountDownLatch goOn = new CountDownLatch(1);
    private final CurrentCrypto current = new CurrentCrypto("crypto.keyset", this::read);
    private final ExecutorService threads = Executors.newCachedThreadPool();

    @AfterEach
    void letEveryThreadEnd() {
        goOn.countDown();
        threads.shutdown();
    }

    @Test
    void makesTheFirstOperationsWaitForTheKeyset() throws Exception {
        threads.submit(() -> current.replaceWith(SLOW));
        assertThat(readingSlowly.await(10, TimeUnit.SECONDS)).isTrue();

        Future<Snapshot> operation = threads.submit(current::get);

        assertThatThrownBy(() -> operation.get(100, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
        goOn.countDown();
        assertThat(operation.get(10, TimeUnit.SECONDS).crypto()).isSameAs(current.get().crypto());
    }

    @Test
    void doesNotMakeOperationsWaitForALaterKeyset() throws Exception {
        current.replaceWith(FIRST);
        Crypto first = current.get().crypto();
        Future<?> replacement = threads.submit(() -> current.replaceWith(SLOW));
        assertThat(readingSlowly.await(10, TimeUnit.SECONDS)).isTrue();

        assertThat(threads.submit(current::get).get(10, TimeUnit.SECONDS).crypto()).isSameAs(first);

        goOn.countDown();
        replacement.get(10, TimeUnit.SECONDS);
        assertThat(current.get().crypto()).isNotSameAs(first);
    }

    @Test
    void reportsAJavaRuntimeThatDoesNotWork() {
        Security.insertProviderAt(new FailingProvider(), 1);
        try {
            current.replaceWith(FIRST);
        } finally {
            Security.removeProvider(FailingProvider.NAME);
        }

        Throwable first = catchThrowable(current::get);
        assertThat(first).isInstanceOf(IllegalStateException.class).hasMessageContaining("SHA-256");
        assertThatIllegalStateException().isThrownBy(current::get).withMessage(first.getMessage()).isNotSameAs(first);
    }

    @Test
    @Timeout(30)
    void doesNotMakeOperationsWaitForeverAfterAnError() {
        CurrentCrypto failing = new CurrentCrypto("crypto.keyset", keyset -> {
            throw new StackOverflowError();
        });
        assertThatExceptionOfType(StackOverflowError.class).isThrownBy(() -> failing.replaceWith(FIRST));

        assertThatIllegalStateException().isThrownBy(failing::get).withMessageContaining("ended in an error");
    }

    private Crypto read(RawSecret keyset) {
        if (keyset.equals(SLOW)) {
            readingSlowly.countDown();
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
        return Crypto.of(Keyset.fromJson(keyset.value()));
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
