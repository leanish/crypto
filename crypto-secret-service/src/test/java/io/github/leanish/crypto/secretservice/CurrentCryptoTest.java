/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.security.MessageDigestSpi;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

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

    @AfterEach
    void letTheSlowReadingEnd() {
        goOn.countDown();
    }

    @Test
    void makesTheFirstOperationsWaitForTheKeyset() throws Exception {
        FutureTask<Void> firstReading = replaceInBackground(SLOW);
        assertThat(readingSlowly.await(10, TimeUnit.SECONDS)).isTrue();

        FutureTask<Snapshot> operation = getInBackground(current);

        assertThatThrownBy(() -> operation.get(100, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
        goOn.countDown();
        firstReading.get(10, TimeUnit.SECONDS);
        assertThat(operation.get(10, TimeUnit.SECONDS).crypto()).isSameAs(cryptoOf(current));
    }

    @Test
    void doesNotMakeOperationsWaitForALaterKeyset() throws Exception {
        current.replaceWith(FIRST);
        Crypto first = cryptoOf(current);
        FutureTask<Void> replacement = replaceInBackground(SLOW);
        assertThat(readingSlowly.await(10, TimeUnit.SECONDS)).isTrue();

        assertThat(cryptoOf(current)).isSameAs(first);

        goOn.countDown();
        replacement.get(10, TimeUnit.SECONDS);
        assertThat(cryptoOf(current)).isNotSameAs(first);
    }

    @Test
    void reportsAJavaRuntimeThatDoesNotWork() {
        Security.insertProviderAt(new FailingProvider(), 1);
        try {
            current.replaceWith(FIRST);
        } finally {
            Security.removeProvider(FailingProvider.NAME);
        }

        Throwable first = catchThrowable(() -> cryptoOf(current)).getCause();
        assertThat(first).isInstanceOf(IllegalStateException.class).hasMessageContaining("SHA-256");
        assertThatThrownBy(() -> cryptoOf(current)).cause()
                .isInstanceOf(IllegalStateException.class).hasMessage(first.getMessage()).isNotSameAs(first);
    }

    @Test
    void doesNotMakeOperationsWaitForeverAfterAnError() {
        CurrentCrypto failing = new CurrentCrypto("crypto.keyset", keyset -> {
            throw new StackOverflowError();
        });
        assertThatExceptionOfType(StackOverflowError.class).isThrownBy(() -> failing.replaceWith(FIRST));

        assertThatThrownBy(() -> cryptoOf(failing)).isInstanceOf(ExecutionException.class)
                .cause().isInstanceOf(IllegalStateException.class).hasMessageContaining("ended in an error");
    }

    private static Crypto cryptoOf(CurrentCrypto current) throws Exception {
        return getInBackground(current).get(10, TimeUnit.SECONDS).crypto();
    }

    private static FutureTask<Snapshot> getInBackground(CurrentCrypto current) {
        return start(new FutureTask<>(current::get));
    }

    private FutureTask<Void> replaceInBackground(RawSecret keyset) {
        return start(new FutureTask<>(() -> {
            current.replaceWith(keyset);
            return null;
        }));
    }

    /** On a daemon thread, so that one that waits forever fails its test without holding the test run. */
    private static <T> FutureTask<T> start(FutureTask<T> task) {
        Thread thread = new Thread(task);
        thread.setDaemon(true);
        thread.start();
        return task;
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
