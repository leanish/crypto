/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/** Checks that the runtime's cryptography gives known answers, with keys that are never used for anything else. */
final class SelfTest {

    private static final byte[] KEY =
            HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static final byte[] MESSAGE = "self-test".getBytes(StandardCharsets.UTF_8);
    private static final byte[] ASSOCIATED_DATA = "crypto".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SEALED = HexFormat.of().parseHex(
            "404142434445464748494a4b91dcc2450b48e270b9154c8263ce3735f6359d5a52da7d6581");
    private static final byte[] HMAC =
            HexFormat.of().parseHex("1812e6ef80edb8b35d41fc0ae0791b71b2846478f18f9d5f702f794839a94276");
    private static final byte[] DIGEST =
            HexFormat.of().parseHex("e44f8f9de495363f127326862d8ecad3afe2006c29182dc2756625123b337bb4");

    private SelfTest() { }

    /** Fails with {@link IllegalStateException} when anything is wrong. */
    static void run(CipherEngine engine) {
        boolean passed;
        try {
            KeyCipher cipher = engine.forKey(KEY.clone());
            passed = Arrays.equals(cipher.open(SEALED.clone(), ASSOCIATED_DATA.clone()), MESSAGE)
                    && Arrays.equals(
                            cipher.open(cipher.seal(MESSAGE.clone(), ASSOCIATED_DATA.clone()), ASSOCIATED_DATA.clone()),
                            MESSAGE)
                    && Arrays.equals(Hmac.sha256(KEY, output -> output.accept(MESSAGE)), HMAC)
                    && Arrays.equals(Digests.sha256(MESSAGE), DIGEST);
        } catch (Exception e) {
            throw new IllegalStateException("The cryptography self-test failed: " + e.getClass().getName());
        }
        if (!passed) {
            throw new IllegalStateException("The cryptography self-test gave a wrong answer");
        }
    }
}
