/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

class MissThrottleTest {

    private static final Duration INTERVAL = Duration.ofSeconds(30);

    private final TestClock clock = new TestClock(Instant.parse("2026-12-01T00:00:00Z"));
    private final MissThrottle throttle = new MissThrottle(INTERVAL, clock);

    @Test
    void letsOneStartPerInterval() {
        assertThat(throttle.tryStart()).isTrue();
        assertThat(throttle.tryStart()).isFalse();

        clock.advance(INTERVAL.minusNanos(1));
        assertThat(throttle.tryStart()).isFalse();

        clock.advance(Duration.ofNanos(1));
        assertThat(throttle.tryStart()).isTrue();
        assertThat(throttle.tryStart()).isFalse();
    }

    @Test
    void letsOneStartEachTimeTheClockGoesBack() {
        assertThat(throttle.tryStart()).isTrue();

        for (int i = 0; i < 3; i++) {
            clock.advance(Duration.ofHours(-1));
            assertThat(throttle.tryStart()).isTrue();
            assertThat(throttle.tryStart()).isFalse();
        }
    }

    @Test
    void takesAnyInterval() {
        MissThrottle once = new MissThrottle(Duration.ofSeconds(Long.MAX_VALUE), clock);

        assertThat(once.tryStart()).isTrue();
        clock.advance(Duration.ofDays(365));
        assertThat(once.tryStart()).isFalse();
    }
}
