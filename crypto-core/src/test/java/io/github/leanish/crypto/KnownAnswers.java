/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Objects;

import tools.jackson.databind.json.JsonMapper;

/** What {@code scripts/known-answers.mjs} computed with another implementation. */
record KnownAnswers(
        List<TokenAnswer> tokens, List<IdAnswer> ids, List<DigestAnswer> digests, List<TextDigestAnswer> textDigests) {

    static KnownAnswers load() {
        try (InputStream json = Objects.requireNonNull(
                KnownAnswers.class.getResourceAsStream("/known-answers.json"), "known-answers.json")) {
            return new JsonMapper().readValue(json, KnownAnswers.class);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    record TokenAnswer(
            String key,
            String keyId,
            String nonce,
            String purpose,
            String contentType,
            String plaintext,
            String aad,
            String token) { }

    record IdAnswer(String key, String domain, List<String> parts, String input, String id) { }

    record DigestAnswer(int length, String digest) { }

    record TextDigestAnswer(String text, String digest) { }
}
