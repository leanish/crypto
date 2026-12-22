/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.List;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

/** What failures and {@code toString} show, causes and suppressed exceptions included. */
class NoLeaksTest {

    private static final String PLAINTEXT = "SENTINEL-PLAINTEXT";
    private static final String DOCUMENT = Keysets.json("k2xq9mpa");
    private static final String MATERIAL = Keysets.material('k');

    private final Crypto crypto = Crypto.of(Keyset.fromJson(DOCUMENT));
    private final Encryptor encryptor = crypto.forPurpose("test");
    private final String token = encryptor.encrypt(PLAINTEXT);
    private final String body = token.substring(token.lastIndexOf('.') + 1);

    @Test
    void failedOperationsShowNoPlaintextsKeysOrTokens() {
        Encryptor withoutTheKey = Crypto.of(Keysets.of("other")).forPurpose("test");

        assertShowNothing(List.of(
                () -> encryptor.decryptBytes(token),
                () -> crypto.forPurpose("other").decrypt(token),
                () -> withoutTheKey.decrypt(token),
                () -> encryptor.decrypt(token.substring(0, token.length() - 4)),
                () -> encryptor.decrypt(token + "="),
                () -> encryptor.decrypt(token.replace("v1.", "v2.")),
                () -> encryptor.decrypt("v1." + body + "." + body),
                () -> encryptor.decrypt(body),
                () -> encryptor.decrypt(PLAINTEXT),
                () -> encryptor.encrypt(PLAINTEXT + "\uD800"),
                () -> encryptor.encrypt(PLAINTEXT.repeat(1_000_000)),
                () -> crypto.idsFor("user").of(PLAINTEXT + "\uD800"),
                () -> crypto.forPurpose(PLAINTEXT + " é"),
                () -> crypto.idsFor(PLAINTEXT + " é")));
    }

    @Test
    void invalidKeysetsShowNoKeys() {
        String member = "\"material\": \"" + MATERIAL + "\"";

        assertShowNothing(List.of(
                () -> Keyset.fromJson(MATERIAL),
                () -> Keyset.fromJson(DOCUMENT + MATERIAL),
                () -> Keyset.fromJson(DOCUMENT.substring(0, DOCUMENT.indexOf(MATERIAL) + 20)),
                () -> Keyset.fromJson(DOCUMENT.replace(MATERIAL, MATERIAL + "=")),
                () -> Keyset.fromJson(DOCUMENT.replace(MATERIAL, MATERIAL + "AAAA")),
                () -> Keyset.fromJson(DOCUMENT.replace(member, member + ", " + member)),
                () -> Keyset.fromJson(DOCUMENT.replace(member, member + ", \"" + MATERIAL + "\": 1")),
                () -> Keyset.fromJson(DOCUMENT.replace("k2xq9mpa", MATERIAL)),
                () -> Keyset.fromJson(DOCUMENT.replace("2020-01-01T00:00:00Z", MATERIAL)),
                () -> Keyset.fromJson(DOCUMENT.replace(Keysets.material('i'), MATERIAL))));
    }

    @Test
    void objectsShowNoKeys() {
        assertShowsNothing(String.join(" ", crypto.toString(), encryptor.toString(), crypto.idsFor("user").toString(),
                Keyset.fromJson(DOCUMENT).toString()));
    }

    private void assertShowNothing(List<ThrowingCallable> failures) {
        for (int i = 0; i < failures.size(); i++) {
            Throwable failure = catchThrowable(failures.get(i));
            assertThat(failure).as("failure %d", i).isNotNull();
            StringWriter shown = new StringWriter();
            failure.printStackTrace(new PrintWriter(shown, true));
            assertShowsNothing(shown.toString());
        }
    }

    private void assertShowsNothing(String shown) {
        assertThat(shown).doesNotContain("SENTINEL", MATERIAL.substring(0, 8), "kkkk", "iiii", body.substring(0, 8));
    }
}
