/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

class KeyScheduleTest {

    private static final Instant T1 = Instant.parse("2026-12-01T00:00:00Z");
    private static final Duration ONE_NANO = Duration.ofNanos(1);

    private final TestClock clock = new TestClock(T1.minus(ONE_NANO));

    @Test
    void encryptsWithTheNewestKeyWhoseTimeHasCome() {
        Encryptor encryptor = encryptor("b@" + T1, "a");
        String early = encryptorAt(T1, "b@" + T1).encrypt("early");

        String underA = encryptor.encrypt("abc");
        assertThat(underA).startsWith("v1.a.");
        assertThat(encryptor.decrypt(early)).isEqualTo("early");

        clock.moveTo(T1);
        String underB = encryptor.encrypt("abc");
        assertThat(underB).startsWith("v1.b.");
        assertThat(encryptor.decrypt(underA)).isEqualTo("abc");

        clock.advance(Duration.ofDays(400));
        assertThat(encryptor.encrypt("abc")).startsWith("v1.b.");
        assertThat(encryptor.decrypt(underB)).isEqualTo("abc");
    }

    @Test
    void goesBackToAnOlderKeyWhenTheNewerOneIsPostponed() {
        clock.moveTo(T1);
        String underB = encryptor("a", "b@" + T1).encrypt("abc");

        Encryptor postponed = encryptor("a", "b@" + T1.plus(ONE_NANO));

        assertThat(postponed.encrypt("abc")).startsWith("v1.a.");
        assertThat(postponed.decrypt(underB)).isEqualTo("abc");
        clock.advance(ONE_NANO);
        assertThat(postponed.encrypt("abc")).startsWith("v1.b.");
    }

    @Test
    void doesNotReadTokensOfARemovedKey() {
        clock.moveTo(T1);
        String underA = encryptor("a").encrypt("abc");
        Encryptor withoutA = encryptor("b@" + T1);

        assertThatThrownBy(() -> withoutA.decrypt(underA)).isInstanceOf(UnknownKeyException.class)
                .hasMessageContaining(": a");
    }

    @Test
    void onlyEncryptionNeedsAKeyWhoseTimeHasCome() {
        Crypto crypto = Crypto.of(Keysets.of("b@" + T1), clock);
        Encryptor encryptor = crypto.forPurpose("test");
        String token = encryptorAt(T1, "b@" + T1).encrypt("abc");

        assertThatThrownBy(() -> encryptor.encrypt("abc")).isInstanceOf(KeyConfigurationException.class);
        assertThat(encryptor.decrypt(token)).isEqualTo("abc");
        assertThat(crypto.idsFor("test").of("abc")).hasSize(43);
    }

    @Test
    void followsAClockThatGoesBack() {
        Encryptor encryptor = encryptor("a@" + T1.minusSeconds(60), "b@" + T1);
        clock.moveTo(T1);
        String underB = encryptor.encrypt("abc");
        assertThat(underB).startsWith("v1.b.");

        clock.moveTo(T1.minusSeconds(1));
        assertThat(encryptor.encrypt("abc")).startsWith("v1.a.");

        clock.moveTo(T1.minusSeconds(61));
        assertThatThrownBy(() -> encryptor.encrypt("abc")).isInstanceOf(KeyConfigurationException.class);
        assertThat(encryptor.decrypt(underB)).isEqualTo("abc");
    }

    @Test
    void understandsProcessesWhoseClocksDiffer() {
        Encryptor behind = encryptorAt(T1.minusSeconds(2), "a", "b@" + T1);
        Encryptor ahead = encryptorAt(T1.plusSeconds(2), "a", "b@" + T1);

        String underA = behind.encrypt("abc");
        String underB = ahead.encrypt("abc");

        assertThat(underA).startsWith("v1.a.");
        assertThat(underB).startsWith("v1.b.");
        assertThat(ahead.decrypt(underA)).isEqualTo("abc");
        assertThat(behind.decrypt(underB)).isEqualTo("abc");
    }

    private Encryptor encryptor(String... keys) {
        return Crypto.of(Keysets.of(keys), clock).forPurpose("test");
    }

    private static Encryptor encryptorAt(Instant instant, String... keys) {
        return Crypto.of(Keysets.of(keys), new TestClock(instant)).forPurpose("test");
    }
}
