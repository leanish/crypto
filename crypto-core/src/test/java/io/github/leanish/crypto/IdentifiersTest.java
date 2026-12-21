/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class IdentifiersTest {

    private final IdGenerator ids = Crypto.of(Keysets.of("a")).idsFor("user");

    @Test
    void dependOnWhereEachPartEnds() {
        assertThat(ids.of("12", "3")).isNotEqualTo(ids.of("1", "23"));
        assertThat(ids.of("ab")).isNotEqualTo(ids.of("a", "b")).isNotEqualTo(ids.of("ab", ""));
    }

    @Test
    void dependOnTheDomain() {
        IdGenerator others = Crypto.of(Keysets.of("a")).idsFor("account");

        assertThat(ids.of("abc")).isNotEqualTo(others.of("abc"));
    }

    @Test
    void surviveTheRotationOfEncryptionKeys() {
        IdGenerator later = Crypto.of(Keysets.of("b", "c@2026-01-01T00:00:00Z")).idsFor("user");

        assertThat(ids.of("abc")).isEqualTo(later.of("abc")).matches("[A-Za-z0-9_-]{43}");
    }

    @Test
    void needParts() {
        assertThatIllegalArgumentException().isThrownBy(ids::of);
        assertThatIllegalArgumentException().isThrownBy(() -> ids.of("a", "\uD800"));
        assertThatNullPointerException().isThrownBy(() -> ids.of("a", null));
        assertThatNullPointerException().isThrownBy(() -> ids.of((String[]) null));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "A", ".a", "-a", "_a", "a b", "a/b", "é", "a\uD800", "a\n"})
    void needAValidName(String name) {
        Crypto crypto = Crypto.of(Keysets.of("a"));

        assertThatIllegalArgumentException().isThrownBy(() -> crypto.idsFor(name));
        assertThatIllegalArgumentException().isThrownBy(() -> crypto.forPurpose(name));
        assertThatIllegalArgumentException().isThrownBy(() -> Crypto.requireValidName(name));
    }

    @Test
    void acceptNamesOf128Characters() {
        String longest = "0" + "a.b-c_d".repeat(18) + "z";

        assertThat(Crypto.requireValidName(longest)).isEqualTo(longest).hasSize(128);
        assertThatIllegalArgumentException().isThrownBy(() -> Crypto.requireValidName(longest + "z"));
    }

    /** NIST's examples for SHA-256. */
    @ParameterizedTest
    @CsvSource({
        "'', 1, e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "abc, 1, ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq, 1, 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "a, 1000000, cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    })
    void digestsMatchNistsExamples(String message, int times, String digest) {
        String text = message.repeat(times);
        byte[] expected = HexFormat.of().parseHex(digest);

        assertThat(Digests.sha256(text.getBytes(StandardCharsets.UTF_8))).isEqualTo(expected);
        assertThat(Digests.sha256(text)).isEqualTo(Base64Url.encode(expected)).hasSize(43);
    }

    @Test
    void digestTextAsUtf8() {
        assertThat(Digests.sha256("käse 渡 🔑"))
                .isEqualTo(Base64Url.encode(Digests.sha256("käse 渡 🔑".getBytes(StandardCharsets.UTF_8))));
        assertThatIllegalArgumentException().isThrownBy(() -> Digests.sha256("\uD800"));
        assertThatNullPointerException().isThrownBy(() -> Digests.sha256((String) null));
        assertThatNullPointerException().isThrownBy(() -> Digests.sha256((byte[]) null));
    }
}
