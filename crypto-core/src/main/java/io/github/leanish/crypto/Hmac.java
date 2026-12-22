/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.GeneralSecurityException;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HMAC-SHA-256. */
final class Hmac {

    private static final String ALGORITHM = "HmacSHA256";

    private Hmac() { }

    /** The code of these pieces, one after the other. */
    static byte[] sha256(byte[] key, List<byte[]> pieces) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(key, ALGORITHM));
            pieces.forEach(mac::update);
            return mac.doFinal();
        } catch (GeneralSecurityException | RuntimeException e) {
            // Names the class only: there is no telling what a provider's exception quotes.
            throw new IllegalStateException("This Java runtime can't use " + ALGORITHM + ": " + e.getClass().getName());
        }
    }
}
