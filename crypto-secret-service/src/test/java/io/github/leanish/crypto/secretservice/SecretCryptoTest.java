/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.leanish.crypto.Crypto;
import io.github.leanish.crypto.DecryptionException;
import io.github.leanish.crypto.Encryptor;
import io.github.leanish.crypto.IdGenerator;
import io.github.leanish.crypto.KeyConfigurationException;
import io.github.leanish.crypto.Keyset;
import io.github.leanish.crypto.MalformedTokenException;
import io.github.leanish.crypto.UnknownKeyException;
import io.github.leanish.crypto.secretservice.SecretCrypto.Options;
import io.github.leanish.secretservice.SecretService;
import io.github.leanish.secretservice.UnknownSecretException;
import io.github.leanish.secretservice.testkit.InMemorySecretStore;

class SecretCryptoTest {

    private static final Instant T1 = Instant.parse("2026-12-01T00:00:00Z");
    private static final Duration FIVE_MINUTES = Duration.ofMinutes(5);
    private static final Duration THIRTY_SECONDS = Duration.ofSeconds(30);
    private static final Duration ONE_MILLISECOND = Duration.ofMillis(1);
    private static final String SECRET = "crypto_keyset";
    private static final String INVALID = "{ \"version\": 1, \"encryption\": \"LEAKED\" }";

    private final InMemorySecretStore store = new InMemorySecretStore();
    private final TestClock clock = new TestClock(T1.minusSeconds(60));
    private final SecretService secrets = SecretService.builder()
            .propertySource(name -> "stored:" + SECRET)
            .store(store)
            .externalReferencePrefix("stored:")
            .clock(clock)
            .build();
    private final SecretCrypto crypto = newAdapter();
    private final Encryptor encryptor = crypto.forPurpose("test");

    private final List<String> warnings = new ArrayList<>();
    private volatile Runnable whenWarned = () -> { };
    private final Logger logger = Logger.getLogger(SecretCrypto.class.getName());
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord entry) {
            warnings.add(entry.getMessage());
            assertThat(entry.getThrown()).isNull();
            whenWarned.run();
        }

        @Override
        public void flush() { }

        @Override
        public void close() { }
    };

    @BeforeEach
    void listenToTheLog() {
        logger.addHandler(handler);
        logger.setUseParentHandlers(false);
    }

    @AfterEach
    void stopListening() {
        logger.removeHandler(handler);
        logger.setUseParentHandlers(true);
    }

    @Test
    void doesWhatCryptoDoes() {
        store.put(SECRET, keyset("a"));
        Crypto fixed = Crypto.of(Keyset.fromJson(keyset("a")));

        assertThat(encryptor.decrypt(encryptor.encrypt("abc"))).isEqualTo("abc");
        assertThat(encryptor.decryptBytes(encryptor.encryptBytes(new byte[] {1}))).containsExactly(1);
        assertThat(fixed.forPurpose("test").decrypt(encryptor.encrypt("abc"))).isEqualTo("abc");
        assertThat(crypto.idsFor("user").of("a", "b")).isEqualTo(fixed.idsFor("user").of("a", "b"));
        assertThat(store.currentFetches(SECRET)).isEqualTo(1);
        assertThat(warnings).isEmpty();
    }

    @Test
    void worksWithAnInlineKeyset() {
        SecretCrypto inline = SecretCrypto.of(SecretService.builder()
                .propertySource(name -> keyset("a"))
                .store(store)
                .externalReferencePrefix("stored:")
                .build(), "crypto.keyset");
        String unknown = encryptedUnder("b");

        assertThat(inline.forPurpose("test").encrypt("abc")).startsWith("v1.a.");
        assertThatThrownBy(() -> inline.forPurpose("test").decrypt(unknown)).isInstanceOf(UnknownKeyException.class)
                .hasNoSuppressedExceptions();
        assertThat(store.currentFetches("crypto.keyset") + store.currentFetches(keyset("a"))).isZero();
    }

    @Test
    void readsTheKeysetAgainForATokenOfANewKey() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        store.rotate(SECRET, keyset("a", "b"));

        assertThat(encryptor.decrypt(encryptedUnder("b"))).isEqualTo("abc");
        assertThat(encryptor.decryptBytes(bytesEncryptedUnder("b"))).containsExactly(7);

        assertThat(store.currentFetches(SECRET)).isEqualTo(2);
    }

    @Test
    void readsTheKeysetOnceInAWhileForUnknownKeys() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");

        for (int i = 0; i < 1_000; i++) {
            String madeUp = encryptedUnder("b").replace("v1.b.", "v1.x" + i + ".");
            assertThatThrownBy(() -> encryptor.decrypt(madeUp)).isInstanceOf(UnknownKeyException.class)
                    .hasNoSuppressedExceptions();
        }
        assertThat(store.currentFetches(SECRET)).isEqualTo(2);

        clock.advance(THIRTY_SECONDS.minus(ONE_MILLISECOND));
        assertUnknownKey("b");
        assertThat(store.currentFetches(SECRET)).isEqualTo(2);

        clock.advance(ONE_MILLISECOND);
        assertUnknownKey("b");
        assertThat(store.currentFetches(SECRET)).isEqualTo(3);
    }

    @Test
    void readsTheKeysetForUnknownKeysAfterTheClockGoesBack() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        assertUnknownKey("b");
        store.rotate(SECRET, keyset("a", "b"));

        clock.advance(Duration.ofHours(-1));

        assertThat(encryptor.decrypt(encryptedUnder("b"))).isEqualTo("abc");
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void readsTheKeysetOnceForUnknownKeysOfSeveralThreads(boolean storeWorks) throws Exception {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        if (!storeWorks) {
            store.remove(SECRET);
        }

        inThreads(16, () -> {
            for (int i = 0; i < 60; i++) {
                assertUnknownKey("b");
            }
        });

        assertThat(store.currentFetches(SECRET)).isEqualTo(2);
    }

    @Test
    void reportsTheStoresFailureWithTheUnknownKey() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        IllegalStateException failure = new IllegalStateException("throttled");
        store.failNext(SECRET, failure);

        assertThatThrownBy(() -> encryptor.decrypt(encryptedUnder("b"))).isInstanceOf(UnknownKeyException.class)
                .hasSuppressedException(failure);

        assertThatThrownBy(() -> encryptor.decrypt(encryptedUnder("b"))).isInstanceOf(UnknownKeyException.class)
                .hasNoSuppressedExceptions();
        assertThat(store.currentFetches(SECRET)).isEqualTo(2);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");
    }

    @Test
    void neverUsesTheStoresPreviousDocument() {
        store.put(SECRET, keyset("a", "b"));
        String underA = encryptedUnder("a");
        assertThat(encryptor.decrypt(underA)).isEqualTo("abc");
        store.rotate(SECRET, keyset("b"));

        clock.advance(FIVE_MINUTES);

        assertThatThrownBy(() -> encryptor.decrypt(underA)).isInstanceOf(UnknownKeyException.class);
        assertThat(store.previousFetches(SECRET)).isZero();
    }

    @Test
    void doesNotReadTheKeysetForMalformedTokens() {
        assertThatThrownBy(() -> encryptor.decrypt("nonsense")).isInstanceOf(MalformedTokenException.class);
        assertThatThrownBy(() -> encryptor.decryptBytes("nonsense")).isInstanceOf(MalformedTokenException.class);

        assertThat(store.currentFetches(SECRET)).isZero();
    }

    @Test
    void doesNotDoADueRefreshForMalformedTokens() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        clock.advance(FIVE_MINUTES);

        assertThatThrownBy(() -> encryptor.decrypt("nonsense")).isInstanceOf(MalformedTokenException.class);

        assertThat(store.currentFetches(SECRET)).isEqualTo(1);
    }

    @Test
    void refusesNullsWithoutReadingTheKeyset() {
        IdGenerator ids = crypto.idsFor("user");

        assertThatNullPointerException().isThrownBy(() -> encryptor.encrypt(null));
        assertThatNullPointerException().isThrownBy(() -> encryptor.encryptBytes(null));
        assertThatNullPointerException().isThrownBy(() -> encryptor.decrypt(null));
        assertThatNullPointerException().isThrownBy(() -> encryptor.decryptBytes(null));
        assertThatNullPointerException().isThrownBy(() -> ids.of("a", null));
        assertThatNullPointerException().isThrownBy(() -> ids.of((String[]) null));

        assertThat(store.currentFetches(SECRET)).isZero();
    }

    @Test
    void doesNotReadTheKeysetAgainForTokensThatAreNotAuthentic() {
        store.put(SECRET, keyset("a"));

        assertThatThrownBy(() -> encryptor.decryptBytes(encryptedUnder("a"))).isInstanceOf(DecryptionException.class);

        assertThat(store.currentFetches(SECRET)).isEqualTo(1);
    }

    @Test
    void changesToALoadedKeyWithoutReadingTheKeyset() {
        store.put(SECRET, keyset("a", "b@" + T1));
        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");

        clock.moveTo(T1.minus(ONE_MILLISECOND));
        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");
        clock.moveTo(T1);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThat(store.currentFetches(SECRET)).isEqualTo(1);

        clock.moveTo(T1.plus(Duration.ofMinutes(4)));
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThat(store.currentFetches(SECRET)).isEqualTo(2);
    }

    @Test
    void encryptsWithAnOldKeyUntilItReadsTheKeysetAgain() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        store.rotate(SECRET, keyset("a", "b"));

        clock.advance(FIVE_MINUTES.minus(ONE_MILLISECOND));
        String underA = encryptor.encrypt("abc");
        assertThat(underA).startsWith("v1.a.");

        clock.advance(ONE_MILLISECOND);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThat(encryptor.decrypt(underA)).isEqualTo("abc");
        assertThat(store.currentFetches(SECRET)).isEqualTo(2);
    }

    @ParameterizedTest
    @ValueSource(strings = {"LEAKED", INVALID})
    void keepsTheLastValidKeyset(String invalid) {
        store.put(SECRET, keyset("a"));
        String underA = encryptor.encrypt("abc");
        store.rotate(SECRET, invalid);

        clock.advance(FIVE_MINUTES);

        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");
        assertThat(encryptor.decrypt(underA)).isEqualTo("abc");
        assertThatThrownBy(() -> encryptor.decrypt(encryptedUnder("b"))).isInstanceOf(UnknownKeyException.class)
                .satisfies(e -> assertThat(e.getSuppressed()).singleElement()
                        .isInstanceOf(KeyConfigurationException.class));
        assertThat(warnings).singleElement().asString().contains("crypto.keyset").doesNotContain("LEAKED");

        store.rotate(SECRET, keyset("a", "b"));
        clock.advance(FIVE_MINUTES);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThatThrownBy(() -> encryptor.decrypt(encryptedUnder("c"))).isInstanceOf(UnknownKeyException.class)
                .hasNoSuppressedExceptions();
        assertThat(warnings).hasSize(1);
    }

    @Test
    void triesAgainWithAKeysetThatArrivedAfterItsOwnRefresh() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        store.rotate(SECRET, INVALID);
        beforeTryingAgain(() -> publish(keyset("a", "b")));

        assertThat(encryptor.decrypt(encryptedUnder("b"))).isEqualTo("abc");
    }

    @Test
    void doesNotReportARejectedKeysetThatWasReplaced() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        store.rotate(SECRET, INVALID);
        beforeTryingAgain(() -> publish(keyset("a", "c")));

        assertThatThrownBy(() -> encryptor.decrypt(encryptedUnder("b"))).isInstanceOf(UnknownKeyException.class)
                .hasNoSuppressedExceptions();
    }

    @Test
    void reportsAKeysetRejectedAfterItsOwnRefresh() {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        store.rotate(SECRET, keyset("a", "c"));
        beforeTryingAgain(() -> publish(INVALID));

        assertThatThrownBy(() -> encryptor.decrypt(encryptedUnder("b"))).isInstanceOf(UnknownKeyException.class)
                .satisfies(e -> assertThat(e.getSuppressed()).singleElement()
                        .isInstanceOf(KeyConfigurationException.class));
        assertThat(encryptor.encrypt("abc")).startsWith("v1.c.");
    }

    @Test
    void reportsARejectedKeysetWithANewExceptionEachTime() {
        store.put(SECRET, INVALID);
        Throwable first = catchThrowable(() -> encryptor.encrypt("abc"));
        first.addSuppressed(new IllegalStateException("something else of the first caller"));

        assertThatThrownBy(() -> encryptor.encrypt("abc")).isInstanceOf(KeyConfigurationException.class)
                .hasMessage(first.getMessage()).hasNoSuppressedExceptions();
    }

    @Test
    void doesNotBringARemovedKeyBack() {
        store.put(SECRET, keyset("a"));
        String underA = encryptor.encrypt("abc");
        store.rotate(SECRET, keyset("b"));
        clock.advance(FIVE_MINUTES);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");

        store.rotate(SECRET, INVALID);
        clock.advance(FIVE_MINUTES);

        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThatThrownBy(() -> encryptor.decrypt(underA)).isInstanceOf(UnknownKeyException.class);
    }

    @Test
    void failsUntilThereIsAValidKeyset() {
        IllegalStateException outage = new IllegalStateException("throttled");
        assertThatThrownBy(() -> encryptor.encrypt("abc")).isInstanceOf(UnknownSecretException.class);
        store.put(SECRET, INVALID);
        store.failNext(SECRET, outage);
        assertThatThrownBy(() -> encryptor.encrypt("abc")).isSameAs(outage);

        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(() -> encryptor.encrypt("abc")).isInstanceOf(KeyConfigurationException.class)
                    .hasMessageNotContaining("LEAKED");
        }
        assertThat(store.currentFetches(SECRET)).isEqualTo(3);

        store.rotate(SECRET, keyset("a"));
        clock.advance(FIVE_MINUTES);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");
    }

    @Test
    void reportsAKeysetWithoutIdentifiersOnUse() {
        store.put(SECRET, keyset("a").replaceAll(", \"ids\".*", " }"));

        IdGenerator ids = crypto.idsFor("user");

        assertThatThrownBy(() -> ids.of("abc")).isInstanceOf(KeyConfigurationException.class);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");
    }

    @Test
    void finishesAnOperationWithTheKeysetItStartedWith() throws Exception {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        CountDownLatch holdsA = new CountDownLatch(1);
        CountDownLatch replaced = new CountDownLatch(1);
        AtomicBoolean pause = new AtomicBoolean();
        ExecutorService thread = Executors.newSingleThreadExecutor(work -> new Thread(work, "slow"));
        try {
            // The first reading of the clock in an operation is secret-service's, and the second chooses the key.
            AtomicBoolean firstReading = new AtomicBoolean(true);
            clock.beforeReading(() -> {
                if (Thread.currentThread().getName().equals("slow") && !firstReading.getAndSet(false)
                        && !pause.getAndSet(true)) {
                    holdsA.countDown();
                    await(replaced);
                }
            });
            Future<String> slow = thread.submit(() -> encryptor.encrypt("abc"));
            await(holdsA);
            store.rotate(SECRET, keyset("b"));
            secrets.updateLatest(SECRET);
            assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");

            replaced.countDown();

            assertThat(slow.get()).startsWith("v1.a.");
        } finally {
            thread.shutdownNow();
        }
    }

    /** The first keyset is invalid because the warning is where a test can hold its reading. */
    @Test
    @Timeout(30)
    void waitsForTheFirstKeyset() throws Exception {
        store.put(SECRET, INVALID);
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        whenWarned = () -> {
            reading.countDown();
            await(goOn);
        };
        FutureTask<String> first = new FutureTask<>(() -> encryptor.encrypt("abc"));
        FutureTask<String> second = new FutureTask<>(() -> encryptor.encrypt("abc"));
        new Thread(first).start();
        await(reading);

        Thread waiting = new Thread(second);
        waiting.start();
        while (waiting.getState() != Thread.State.WAITING) {
            Thread.onSpinWait();
        }
        goOn.countDown();

        assertThatThrownBy(first::get).hasCauseInstanceOf(KeyConfigurationException.class);
        assertThatThrownBy(second::get).hasCauseInstanceOf(KeyConfigurationException.class);
        assertThat(store.currentFetches(SECRET)).isEqualTo(1);
    }

    @Test
    @Timeout(30)
    void doesNotWaitForALaterKeyset() throws Exception {
        store.put(SECRET, keyset("a"));
        encryptor.encrypt("abc");
        store.rotate(SECRET, INVALID);
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        whenWarned = () -> {
            reading.countDown();
            await(goOn);
        };
        FutureTask<Void> refresh = new FutureTask<>(() -> secrets.updateLatest(SECRET), null);
        new Thread(refresh).start();
        await(reading);

        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");

        goOn.countDown();
        refresh.get();
    }

    @Test
    void worksWhileTheKeysetChanges() throws Exception {
        store.put(SECRET, keyset("a", "b@" + T1));
        String underA = encryptor.encrypt("abc");
        AtomicBoolean done = new AtomicBoolean();
        ExecutorService changes = Executors.newSingleThreadExecutor();
        try {
            Future<?> changing = changes.submit(() -> {
                for (int i = 0; !done.get(); i++) {
                    store.rotate(SECRET, i % 2 == 0 ? keyset("a", "b@" + T1, "c") : keyset("a", "b@" + T1));
                    clock.advance(Duration.ofSeconds(1));
                    secrets.updateLatest(SECRET);
                }
            });
            inThreads(8, () -> {
                for (int i = 0; i < 2_000; i++) {
                    assertThat(encryptor.decrypt(underA)).isEqualTo("abc");
                    assertThat(encryptor.encrypt("abc")).containsPattern("^v1\\.[abc]\\.");
                }
            });
            done.set(true);
            changing.get();
        } finally {
            changes.shutdownNow();
        }
    }

    @Test
    void checksNamesAndOptionsAtOnce() {
        assertThatIllegalArgumentException().isThrownBy(() -> crypto.forPurpose("Not valid"));
        assertThatIllegalArgumentException().isThrownBy(() -> crypto.idsFor("Not valid"));
        assertThatNullPointerException().isThrownBy(() -> SecretCrypto.of(secrets, "crypto.keyset", null));
        for (Duration invalid : List.of(Duration.ZERO, Duration.ofSeconds(-1))) {
            assertThatIllegalArgumentException().isThrownBy(() -> new Options(invalid, FIVE_MINUTES, clock))
                    .withMessageContaining("refreshInterval");
            assertThatIllegalArgumentException().isThrownBy(() -> new Options(FIVE_MINUTES, invalid, clock))
                    .withMessageContaining("missRefreshInterval");
        }
        assertThatNullPointerException().isThrownBy(() -> new Options(FIVE_MINUTES, FIVE_MINUTES, null));
        assertThat(Options.defaults()).isEqualTo(new Options(FIVE_MINUTES, THIRTY_SECONDS, Clock.systemUTC()));
    }

    @Test
    void needsTheProperty() {
        SecretService empty = SecretService.builder().propertySource(name -> null).build();

        assertThatIllegalStateException().isThrownBy(() -> SecretCrypto.of(empty, "crypto.keyset"))
                .withMessageContaining("crypto.keyset");
    }

    private SecretCrypto newAdapter() {
        return SecretCrypto.of(secrets, "crypto.keyset", new Options(FIVE_MINUTES, THIRTY_SECONDS, clock));
    }

    private void publish(String document) {
        store.rotate(SECRET, document);
        secrets.updateLatest(SECRET);
    }

    /**
     * Does this once, after the read that a token with an unknown key causes, which has to be the store's second one, and
     * before the operation is tried again.
     */
    private void beforeTryingAgain(Runnable action) {
        AtomicInteger readings = new AtomicInteger();
        // The clock is read when the store answers, and then to know whether the second try has to refresh.
        clock.beforeReading(() -> {
            if (store.currentFetches(SECRET) == 2 && readings.incrementAndGet() == 2) {
                action.run();
            }
        });
    }

    private void assertUnknownKey(String id) {
        assertThat(catchThrowable(() -> encryptor.decrypt(encryptedUnder(id)))).isInstanceOf(UnknownKeyException.class);
    }

    private static String encryptedUnder(String id) {
        return Crypto.of(Keyset.fromJson(keyset(id))).forPurpose("test").encrypt("abc");
    }

    private static String bytesEncryptedUnder(String id) {
        return Crypto.of(Keyset.fromJson(keyset(id))).forPurpose("test").encryptBytes(new byte[] {7});
    }

    /** A keyset with these keys, given as {@code id} or {@code id@primaryFrom}; without an instant, later ones are newer. */
    private static String keyset(String... keys) {
        List<String> all = Arrays.asList(keys);
        return "{ \"version\": 1, \"encryption\": { \"keys\": { "
                + all.stream().map(key -> encryptionKey(key, all.indexOf(key))).collect(Collectors.joining(", "))
                + " } }, \"ids\": { \"primary\": \"i\", \"keys\": { \"i\": \"" + material("i") + "\" } } }";
    }

    private static String encryptionKey(String key, int index) {
        String[] idAndInstant = key.split("@", 2);
        Instant primaryFrom = idAndInstant.length == 1
                ? Instant.parse("2020-01-01T00:00:00Z").plusSeconds(index)
                : Instant.parse(idAndInstant[1]);
        return "\"" + idAndInstant[0] + "\": { \"material\": \"" + material(idAndInstant[0]) + "\", \"primaryFrom\": \""
                + primaryFrom + "\" }";
    }

    private static String material(String id) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) id.charAt(0));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void inThreads(int count, Runnable work) throws Exception {
        ExecutorService threads = Executors.newFixedThreadPool(count);
        try {
            List<Future<?>> all = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                all.add(threads.submit(work));
            }
            for (Future<?> one : all) {
                one.get();
            }
        } finally {
            threads.shutdownNow();
        }
    }
}
