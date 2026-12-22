/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import java.security.Key;
import java.security.MessageDigestSpi;
import java.security.Provider;
import java.security.ProviderException;
import java.security.SecureRandomSpi;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.MacSpi;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** What happens when the provider that the Java runtime prefers fails and says more than it should. */
class ProviderFailuresTest {

    private static final String SENTINEL = "SENTINEL";

    private final Crypto crypto = Crypto.of(Keysets.of("a"));

    @BeforeEach
    void preferTheFailingProvider() {
        prefer(FailingSeed.class);
    }

    @AfterEach
    void removeIt() {
        Security.removeProvider(FailingProvider.NAME);
    }

    @Test
    void identifiersFailWithoutDetails() {
        assertFailsWithoutDetails(() -> crypto.idsFor("user").of("abc"), "HmacSHA256");
    }

    @Test
    void digestsFailWithoutDetails() {
        assertFailsWithoutDetails(() -> Digests.sha256("abc"), "SHA-256");
    }

    @Test
    void startingFailsWithoutDetails() {
        assertFailsWithoutDetails(() -> Crypto.of(Keysets.of("a")), "SecureRandom");
    }

    @Test
    void newKeysetsFailWithoutDetails() {
        assertFailsWithoutDetails(Keyset::generateJson, "SecureRandom");
    }

    @Test
    void newKeysetsFailWithoutDetailsWhenADrawFails() {
        prefer(FailingDraw.class);

        assertFailsWithoutDetails(Keyset::generateJson, "SecureRandom");
    }

    private static void prefer(Class<? extends SecureRandomSpi> random) {
        Security.removeProvider(FailingProvider.NAME);
        Security.insertProviderAt(new FailingProvider(random), 1);
    }

    private static void assertFailsWithoutDetails(ThrowingCallable operation, String subject) {
        assertThatIllegalStateException().isThrownBy(operation)
                .withMessageContaining(subject).withMessageContaining("Exception")
                .withMessageNotContaining(SENTINEL).withNoCause();
    }

    private static ProviderException failure() {
        return new ProviderException(SENTINEL, new IllegalArgumentException(SENTINEL));
    }

    private static final class FailingProvider extends Provider {

        private static final String NAME = "Failing";
        private static final long serialVersionUID = 1L;

        FailingProvider(Class<? extends SecureRandomSpi> random) {
            super(NAME, "1", "Fails at everything");
            put("Mac.HmacSHA256", FailingMac.class.getName());
            put("MessageDigest.SHA-256", FailingDigest.class.getName());
            put("SecureRandom.Failing", random.getName());
        }
    }

    /** Fails at the end: a MAC that failed to start would be replaced by the next provider's. */
    public static final class FailingMac extends MacSpi {

        @Override
        protected int engineGetMacLength() {
            return 32;
        }

        @Override
        protected void engineInit(Key key, AlgorithmParameterSpec parameters) { }

        @Override
        protected void engineUpdate(byte input) { }

        @Override
        protected void engineUpdate(byte[] input, int offset, int length) { }

        @Override
        protected byte[] engineDoFinal() {
            throw failure();
        }

        @Override
        protected void engineReset() { }
    }

    public static final class FailingDigest extends MessageDigestSpi {

        @Override
        protected void engineUpdate(byte input) { }

        @Override
        protected void engineUpdate(byte[] input, int offset, int length) { }

        @Override
        protected byte[] engineDigest() {
            throw failure();
        }

        @Override
        protected void engineReset() { }
    }

    /** Fails before it can draw anything. */
    public static final class FailingSeed extends SecureRandomSpi {

        private static final long serialVersionUID = 1L;

        private final byte[] seed = readSeed();

        private static byte[] readSeed() {
            throw failure();
        }

        @Override
        protected void engineSetSeed(byte[] seed) { }

        @Override
        protected void engineNextBytes(byte[] bytes) { }

        @Override
        protected byte[] engineGenerateSeed(int length) {
            return seed.clone();
        }
    }

    public static final class FailingDraw extends SecureRandomSpi {

        private static final long serialVersionUID = 1L;

        @Override
        protected void engineSetSeed(byte[] seed) { }

        @Override
        protected void engineNextBytes(byte[] bytes) {
            throw failure();
        }

        @Override
        protected byte[] engineGenerateSeed(int length) {
            return new byte[length];
        }
    }
}
