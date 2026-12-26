/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.function.Function;

import io.github.leanish.crypto.Crypto;
import io.github.leanish.crypto.Encryptor;
import io.github.leanish.crypto.IdGenerator;
import io.github.leanish.crypto.KeyConfigurationException;
import io.github.leanish.crypto.Keyset;
import io.github.leanish.crypto.UnknownKeyException;
import io.github.leanish.crypto.secretservice.CurrentCrypto.Snapshot;
import io.github.leanish.secretservice.RawSecret;
import io.github.leanish.secretservice.SecretExecutor;
import io.github.leanish.secretservice.SecretService;

/**
 * Does what {@link Crypto} does with the keyset that a secret-service property holds or refers to, and follows the changes
 * of a stored one. Safe for concurrent use.
 *
 * <p>The first operation reads a stored keyset. It is read again, by an operation, every {@link Options#refreshInterval} and
 * when a token names a key it doesn't have. While that read fails, the last keyset is used for as long as the service's
 * {@code maxAgeIfError} allows. A new document that isn't a valid keyset is logged and changes nothing. A keyset
 * in the property itself never changes.
 */
public final class SecretCrypto {

    private final SecretExecutor<RawSecret> executor;
    private final CurrentCrypto current;
    private final MissThrottle misses;

    private SecretCrypto(SecretExecutor<RawSecret> executor, CurrentCrypto current, MissThrottle misses) {
        this.executor = executor;
        this.current = current;
        this.misses = misses;
    }

    /** Uses the default {@link Options}. */
    public static SecretCrypto of(SecretService secrets, String keysetProperty) {
        return of(secrets, keysetProperty, Options.defaults());
    }

    /**
     * Uses the keyset of a property, without reading it from the store yet.
     *
     * @param keysetProperty the property's name, a constant of the application. It can't be a secret: exceptions and logs
     *     show it
     * @throws IllegalStateException when the property has no value
     */
    public static SecretCrypto of(SecretService secrets, String keysetProperty, Options options) {
        Objects.requireNonNull(options, "options");
        CurrentCrypto current = new CurrentCrypto(
                keysetProperty, keyset -> Crypto.of(Keyset.fromJson(keyset.value()), options.clock()));
        // Without withAutoUpdateOn: it would also try the store's previous document, and a key removed from the current one
        // would keep working.
        SecretExecutor<RawSecret> executor = secrets.executorBuilderFor(keysetProperty, RawSecret.class)
                .withRefreshInterval(options.refreshInterval())
                .withUpdateListener(current::replaceWith)
                .build();
        return new SecretCrypto(executor, current, new MissThrottle(options.missRefreshInterval(), options.clock()));
    }

    /**
     * Encrypts and decrypts one kind of data with the current keyset. See {@link Crypto#forPurpose}.
     *
     * <p>Its operations also throw what secret-service does when there is no keyset to use and reading it fails, and
     * {@link KeyConfigurationException} when there has been no valid one. Decrypting gets a keyset before it looks at the
     * token, so with a malformed token these come first.
     *
     * @throws IllegalArgumentException when the purpose isn't valid
     */
    public Encryptor forPurpose(String purpose) {
        return new LiveEncryptor(Crypto.requireValidName(purpose));
    }

    /**
     * Derives identifiers for one kind of data with the current keyset. See {@link Crypto#idsFor}.
     *
     * <p>{@link IdGenerator#of} also throws what secret-service does when there is no keyset to use and reading it fails, and
     * {@link KeyConfigurationException} when there has been no valid one or the current one has no key for identifiers.
     *
     * @throws IllegalArgumentException when the domain isn't valid
     */
    public IdGenerator idsFor(String domain) {
        Crypto.requireValidName(domain);
        return parts -> {
            requireNoNulls(parts);
            return withCurrent(crypto -> crypto.idsFor(domain).of(parts));
        };
    }

    private static void requireNoNulls(String... parts) {
        for (String part : parts) {
            Objects.requireNonNull(part, "part");
        }
    }

    /** Runs the operation inside the executor, which reads the keyset when it has to, with one keyset from start to end. */
    private <R> R withCurrent(Function<Crypto, R> operation) {
        return executor.<R, RuntimeException>run(keyset -> operation.apply(current.get().crypto()));
    }

    /**
     * Does the same after reading the keyset again. If the one in use still doesn't have the key and isn't the last one
     * read, the exception says why.
     */
    private <R> R withRefreshed(Function<Crypto, R> operation) {
        return executor.<R, RuntimeException>run(keyset -> {
            Snapshot now = current.get();
            try {
                return operation.apply(now.crypto());
            } catch (UnknownKeyException e) {
                now.rejection().ifPresent(rejection -> e.addSuppressed(rejection.get()));
                throw e;
            }
        });
    }

    /** Decrypts, and when the keyset doesn't have the token's key, reads the keyset again and tries once more. */
    private <R> R decrypt(String token, Function<Crypto, R> operation) {
        Objects.requireNonNull(token, "token");
        try {
            return withCurrent(operation);
        } catch (UnknownKeyException e) {
            if (!misses.tryStart()) {
                throw e;
            }
            refreshAfter(e);
        }
        return withRefreshed(operation);
    }

    private void refreshAfter(UnknownKeyException miss) {
        try {
            executor.updateLatest();
        } catch (RuntimeException e) {
            miss.addSuppressed(e);
            throw miss;
        }
    }

    /**
     * How a {@link SecretCrypto} follows its keyset.
     *
     * @param refreshInterval how long after reading the keyset an operation reads it again. By default the service does it a
     *     little earlier
     * @param missRefreshInterval how long after a token with an unknown key asks for a read of the keyset another token can
     *     ask for one, which bounds what made-up tokens cost. If the clock goes back, one can at once. While another read is
     *     under way, these wait for it, and then follow one another
     * @param clock measures {@code missRefreshInterval} and decides which key encrypts; {@code refreshInterval} goes by
     *     secret-service's clock
     */
    public record Options(Duration refreshInterval, Duration missRefreshInterval, Clock clock) {

        /** Validates the intervals, which have to be positive. */
        public Options {
            requirePositive(refreshInterval, "refreshInterval");
            requirePositive(missRefreshInterval, "missRefreshInterval");
            Objects.requireNonNull(clock, "clock");
        }

        /** 5 minutes, 30 seconds and the system's UTC clock. */
        public static Options defaults() {
            return new Options(Duration.ofMinutes(5), Duration.ofSeconds(30), Clock.systemUTC());
        }

        private static void requirePositive(Duration interval, String name) {
            if (interval.isNegative() || interval.isZero()) {
                throw new IllegalArgumentException(name + " isn't positive: " + interval);
            }
        }
    }

    private final class LiveEncryptor implements Encryptor {

        private final String purpose;

        LiveEncryptor(String purpose) {
            this.purpose = purpose;
        }

        @Override
        public String encrypt(String plaintext) {
            Objects.requireNonNull(plaintext, "plaintext");
            return withCurrent(crypto -> crypto.forPurpose(purpose).encrypt(plaintext));
        }

        @Override
        public String decrypt(String token) {
            return SecretCrypto.this.decrypt(token, crypto -> crypto.forPurpose(purpose).decrypt(token));
        }

        @Override
        public String encryptBytes(byte[] plaintext) {
            Objects.requireNonNull(plaintext, "plaintext");
            return withCurrent(crypto -> crypto.forPurpose(purpose).encryptBytes(plaintext));
        }

        @Override
        public byte[] decryptBytes(String token) {
            return SecretCrypto.this.decrypt(token, crypto -> crypto.forPurpose(purpose).decryptBytes(token));
        }
    }
}
