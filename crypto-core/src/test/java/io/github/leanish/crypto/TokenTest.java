/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class TokenTest {

    /** 28 bytes, the shortest body. */
    private static final String BODY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static final int MAX_BODY_BYTES = 16 * 1024 * 1024 + 28;

    @Test
    void acceptsTheShortestAndTheLongest() {
        assertThat(Crypto.requireWellFormed("v1.a." + BODY)).isEqualTo("v1.a." + BODY);

        String longest = "v1.0123456789abcdef." + Base64Url.encode(new byte[MAX_BODY_BYTES]);
        assertThat(Crypto.requireWellFormed(longest)).isEqualTo(longest);
        assertMalformed(longest + "A", "it is too long");
        assertMalformed("v1.a." + Base64Url.encode(new byte[MAX_BODY_BYTES + 1]), "body is too long");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "v1", "v1.a", "v1.a." + BODY + ".", "v1.a." + BODY + ".x", ".v1.a." + BODY})
    void needsThreeParts(String text) {
        assertMalformed(text, "three parts");
    }

    @Test
    void refusesAFloodOfDots() {
        assertMalformed(".".repeat(22_369_679), "three parts");
    }

    @ParameterizedTest
    @ValueSource(strings = {"v2.a." + BODY, "V1.a." + BODY, ".a." + BODY, " v1.a." + BODY})
    void needsAKnownVersion(String text) {
        assertMalformed(text, "version");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "0123456789abcdefg", "A", "a-b", "a b", "é", "a\n"})
    void needsAValidKeyId(String keyId) {
        assertMalformed("v1." + keyId + "." + BODY, "key id");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        BODY + "==", // padding
        "+" + BODY, "/" + BODY, " " + BODY, BODY + "\n", "é" + BODY, "\u0141" + BODY, // other characters
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB", // bits after the last byte
        BODY + "AAA" // no number of bytes gives this length
    })
    void needsCanonicalBase64Url(String body) {
        assertMalformed("v1.a." + body, "Base64URL");
    }

    @Test
    void needsRoomForTheNonceAndTheTag() {
        assertMalformed("v1.a." + Base64Url.encode(new byte[27]), "too short");
        assertMalformed("v1.a.", "too short");
    }

    private static void assertMalformed(String text, String problem) {
        assertThatThrownBy(() -> Crypto.requireWellFormed(text)).isInstanceOf(MalformedTokenException.class)
                .hasMessageContaining(problem);
    }
}
