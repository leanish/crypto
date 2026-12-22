/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto.secretservice;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.jspecify.annotations.Nullable;

/** Lets a token with an unknown key cause a read of the keyset, but not too often. */
final class MissThrottle {

    private final Duration interval;
    private final Clock clock;
    private @Nullable Instant lastStart;

    MissThrottle(Duration interval, Clock clock) {
        this.interval = interval;
        this.clock = clock;
    }

    /**
     * Whether the caller can read the keyset now. If so, nobody else can until the interval has passed or the clock has gone
     * back: waiting for it to catch up could take much longer than the interval, and tokens can't move it.
     */
    synchronized boolean tryStart() {
        Instant now = clock.instant();
        if (lastStart != null && isWithinTheInterval(Duration.between(lastStart, now))) {
            return false;
        }
        lastStart = now;
        return true;
    }

    private boolean isWithinTheInterval(Duration elapsed) {
        return !elapsed.isNegative() && elapsed.compareTo(interval) < 0;
    }
}
