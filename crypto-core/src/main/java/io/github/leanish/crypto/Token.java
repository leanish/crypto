/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.Objects;

/** The text of something encrypted: {@code v1.<key id>.<body in Base64URL>}. */
final class Token {

    static final String VERSION = "v1";
    static final int MAX_PLAINTEXT_BYTES = 16 << 20;
    static final int NONCE_BYTES = 12;
    static final int TAG_BYTES = 16;

    private static final int MIN_BODY_BYTES = NONCE_BYTES + TAG_BYTES;
    private static final int MAX_BODY_BYTES = MIN_BODY_BYTES + MAX_PLAINTEXT_BYTES;
    private static final int MAX_LENGTH =
            VERSION.length() + 1 + KeyIds.MAX_LENGTH + 1 + Math.toIntExact((4L * MAX_BODY_BYTES + 2) / 3);

    private final String keyId;
    private final byte[] body;

    Token(String keyId, byte[] body) {
        this.keyId = keyId;
        this.body = body;
    }

    /**
     * Reads a token without checking that it is authentic.
     *
     * @throws MalformedTokenException when it isn't exactly what {@link #toText} writes
     */
    static Token parse(String text) {
        Objects.requireNonNull(text, "token");
        require(text.length() <= MAX_LENGTH, "it is too long");
        int first = text.indexOf('.');
        int second = text.indexOf('.', first + 1);
        require(second >= 0 && text.indexOf('.', second + 1) < 0, "it doesn't have three parts");
        require(text.substring(0, first).equals(VERSION), "its version isn't " + VERSION);
        String keyId = text.substring(first + 1, second);
        require(KeyIds.isValid(keyId), "its key id is invalid");
        byte[] body = Base64Url.decode(text.substring(second + 1))
                .orElseThrow(() -> malformed("its body isn't Base64URL without padding"));
        require(body.length >= MIN_BODY_BYTES, "its body is too short");
        require(body.length <= MAX_BODY_BYTES, "its body is too long");
        return new Token(keyId, body);
    }

    String toText() {
        return VERSION + "." + keyId + "." + Base64Url.encode(body);
    }

    String keyId() {
        return keyId;
    }

    byte[] body() {
        return body;
    }

    private static void require(boolean valid, String problem) {
        if (!valid) {
            throw malformed(problem);
        }
    }

    private static MalformedTokenException malformed(String problem) {
        return new MalformedTokenException("The token is malformed: " + problem);
    }
}
