/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.concurrent.Callable;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HMAC-SHA-256 of pieces given one at a time. */
final class Hmac {

    private static final String ALGORITHM = "HmacSHA256";

    private final Mac mac;

    private Hmac(Mac mac) {
        this.mac = mac;
    }

    static Hmac with(byte[] key) {
        return new Hmac(withoutDetails(() -> {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(key, ALGORITHM));
            return mac;
        }));
    }

    void add(byte[] piece) {
        withoutDetails(() -> {
            mac.update(piece);
            return mac;
        });
    }

    /** The code of the pieces, one after the other. */
    byte[] code() {
        return withoutDetails(mac::doFinal);
    }

    private static <T> T withoutDetails(Callable<T> step) {
        try {
            return step.call();
        } catch (Exception e) {
            throw ProviderFailure.of(ALGORITHM, e);
        }
    }
}
