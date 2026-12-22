/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.leanish.crypto.KnownAnswers.DigestAnswer;
import io.github.leanish.crypto.KnownAnswers.IdAnswer;
import io.github.leanish.crypto.KnownAnswers.TextDigestAnswer;
import io.github.leanish.crypto.KnownAnswers.TokenAnswer;

class KnownAnswersTest {

    private static final HexFormat HEX = HexFormat.of();
    /** The message of this length ends in the last ASCII character. The ones up to it are texts, and the longer ones aren't. */
    private static final int LONGEST_TEXT = 121;

    @ParameterizedTest
    @MethodSource("tokens")
    void tokensAreAsPublished(TokenAnswer answer) {
        Encryptor encryptor = cryptoWithFixedNonce(answer).forPurpose(answer.purpose());
        byte[] plaintext = HEX.parseHex(answer.plaintext());

        if (answer.contentType().equals("text")) {
            String text = new String(plaintext, StandardCharsets.UTF_8);
            assertThat(encryptor.encrypt(text)).isEqualTo(answer.token());
            assertThat(encryptor.decrypt(answer.token())).isEqualTo(text);
        } else {
            assertThat(encryptor.encryptBytes(plaintext)).isEqualTo(answer.token());
            assertThat(encryptor.decryptBytes(answer.token())).isEqualTo(plaintext);
        }
    }

    @ParameterizedTest
    @MethodSource("ids")
    void identifiersAreAsPublished(IdAnswer answer) {
        IdKey key = new IdKey("i", KeyMaterial.parse(answer.key()).orElseThrow());
        Crypto crypto = Crypto.of(new Keyset(List.of(), Optional.of(key)));

        assertThat(crypto.idsFor(answer.domain()).of(answer.parts().toArray(String[]::new))).isEqualTo(answer.id());
    }

    @ParameterizedTest
    @MethodSource("digests")
    void digestsAreAsPublished(DigestAnswer answer) {
        byte[] message = new byte[answer.length()];
        for (int i = 0; i < message.length; i++) {
            message[i] = (byte) (7 + i);
        }

        assertThat(HEX.formatHex(Digests.sha256(message))).isEqualTo(answer.digest());
        if (message.length <= LONGEST_TEXT) {
            assertThat(Digests.sha256(new String(message, StandardCharsets.UTF_8)))
                    .isEqualTo(Base64.getUrlEncoder().withoutPadding().encodeToString(HEX.parseHex(answer.digest())));
        }
    }

    @ParameterizedTest
    @MethodSource("textDigests")
    void digestsOfTextsAreAsPublished(TextDigestAnswer answer) {
        assertThat(Digests.sha256(answer.text())).isEqualTo(answer.digest());
    }

    static List<TokenAnswer> tokens() {
        return KnownAnswers.load().tokens();
    }

    static List<IdAnswer> ids() {
        return KnownAnswers.load().ids();
    }

    static List<DigestAnswer> digests() {
        return KnownAnswers.load().digests();
    }

    static List<TextDigestAnswer> textDigests() {
        return KnownAnswers.load().textDigests();
    }

    private static Crypto cryptoWithFixedNonce(TokenAnswer answer) {
        EncryptionKey key = new EncryptionKey(
                answer.keyId(), KeyMaterial.parse(answer.key()).orElseThrow(), Keysets.LONG_AGO);
        return Crypto.of(
                new Keyset(List.of(key), Optional.empty()), Clock.systemUTC(), Engines.withNonce(HEX.parseHex(answer.nonce())));
    }
}
