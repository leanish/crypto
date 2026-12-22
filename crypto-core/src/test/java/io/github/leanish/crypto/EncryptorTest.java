/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EncryptorTest {

    private static final int MAX_BYTES = 16 * 1024 * 1024;

    private final Encryptor encryptor = Crypto.of(Keysets.of("k2xq9mpa")).forPurpose("test");

    @ParameterizedTest
    @ValueSource(strings = {"", "abc", "käse 渡 🔑", "\0", "\uFEFFmarked"})
    void givesTheTextBack(String text) {
        assertThat(encryptor.decrypt(encryptor.encrypt(text))).isEqualTo(text);
    }

    @Test
    void givesTheBytesBack() {
        byte[] bytes = {0, -1, 127, -128};

        assertThat(encryptor.decryptBytes(encryptor.encryptBytes(bytes))).isEqualTo(bytes);
        assertThat(encryptor.decryptBytes(encryptor.encryptBytes(new byte[0]))).isEmpty();
    }

    @Test
    void namesTheVersionAndTheKeyInTheToken() {
        assertThat(encryptor.encrypt("")).startsWith("v1.k2xq9mpa.").hasSize(50);
        assertThat(encryptor.encrypt("abc")).startsWith("v1.k2xq9mpa.").hasSize(54);
    }

    @Test
    void neverRepeatsAToken() {
        Set<String> tokens = new HashSet<>();

        for (int i = 0; i < 100_000; i++) {
            tokens.add(encryptor.encrypt("same"));
        }

        assertThat(tokens).hasSize(100_000);
    }

    @Test
    void refusesATokenOfAnotherPurpose() {
        String token = encryptor.encrypt("abc");
        Encryptor other = Crypto.of(Keysets.of("k2xq9mpa")).forPurpose("other");

        assertThatThrownBy(() -> other.decrypt(token)).isInstanceOf(DecryptionException.class)
                .hasMessageContainingAll("k2xq9mpa", "other");
    }

    @Test
    void refusesToReadTextAsBytesAndTheReverse() {
        String text = encryptor.encrypt("abc");
        String bytes = encryptor.encryptBytes(new byte[] {'a', 'b', 'c'});

        assertThatThrownBy(() -> encryptor.decryptBytes(text)).isInstanceOf(DecryptionException.class);
        assertThatThrownBy(() -> encryptor.decrypt(bytes)).isInstanceOf(DecryptionException.class);
    }

    @Test
    void refusesATokenOfAKeyItDoesNotHave() {
        String token = Crypto.of(Keysets.of("other")).forPurpose("test").encrypt("abc");

        assertThatThrownBy(() -> encryptor.decrypt(token)).isInstanceOf(UnknownKeyException.class)
                .hasMessageContaining("other");
    }

    @Test
    void refusesATokenOfAnotherKeyWithTheSameId() {
        Keyset sameId = Keyset.fromJson(Keysets.json("k2xq9mpa")
                .replace(Keysets.material('k'), Keysets.material('x')));

        String token = Crypto.of(sameId).forPurpose("test").encrypt("abc");

        assertThatThrownBy(() -> encryptor.decrypt(token)).isInstanceOf(DecryptionException.class);
    }

    @Test
    void refusesATokenWithAnyChange() {
        String token = encryptor.encrypt("abc");

        for (int i = 0; i < token.length(); i++) {
            String before = token.substring(0, i);
            char changed = token.charAt(i) == 'a' ? 'b' : 'a';
            assertRefused(before + changed + token.substring(i + 1));
            assertRefused(before + token.substring(i + 1));
            assertRefused(before + changed + token.substring(i));
        }
        assertRefused(token + "a");
    }

    @Test
    void acceptsUpTo16MiB() {
        String text = "a".repeat(MAX_BYTES);
        assertThat(encryptor.decrypt(encryptor.encrypt(text))).isEqualTo(text);
        assertThat(encryptor.decryptBytes(encryptor.encryptBytes(new byte[MAX_BYTES]))).hasSize(MAX_BYTES);

        String oneByteMore = "é" + "a".repeat(MAX_BYTES - 1);
        assertThatIllegalArgumentException().isThrownBy(() -> encryptor.encrypt(oneByteMore));
        assertThatIllegalArgumentException().isThrownBy(() -> encryptor.encryptBytes(new byte[MAX_BYTES + 1]));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a\uD800b", "\uDC00", "a\uD800", "\uDC00\uD800"})
    void refusesTextWithAnUnpairedSurrogate(String text) {
        assertThatIllegalArgumentException().isThrownBy(() -> encryptor.encrypt(text));
    }

    @Test
    void refusesAuthenticTextThatIsNotUtf8() throws Exception {
        String bytes = "v1.k2xq9mpa.";
        byte[] associatedData = tuple("crypto-token", "v1", "k2xq9mpa", "test", "text");
        byte[] key = "k".repeat(32).getBytes(StandardCharsets.US_ASCII);

        String token = bytes + Base64Url.encode(
                JcaCipherEngine.create().forKey(key).seal(new byte[] {'a', (byte) 0xC3}, associatedData));

        assertThatThrownBy(() -> encryptor.decrypt(token)).isInstanceOf(MalformedTokenException.class);
    }

    @Test
    void rejectsNulls() {
        assertThatNullPointerException().isThrownBy(() -> encryptor.encrypt(null));
        assertThatNullPointerException().isThrownBy(() -> encryptor.encryptBytes(null));
        assertThatNullPointerException().isThrownBy(() -> encryptor.decrypt(null));
        assertThatNullPointerException().isThrownBy(() -> encryptor.decryptBytes(null));
    }

    @Test
    void worksFromSeveralThreads() throws Exception {
        ExecutorService threads = Executors.newFixedThreadPool(8);
        try {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int thread = 0; thread < 8; thread++) {
                String text = "thread " + thread;
                results.add(threads.submit(() -> {
                    boolean correct = true;
                    for (int i = 0; i < 2_000; i++) {
                        correct &= encryptor.decrypt(encryptor.encrypt(text)).equals(text);
                    }
                    return correct;
                }));
            }
            for (Future<Boolean> result : results) {
                assertThat(result.get()).isTrue();
            }
        } finally {
            threads.shutdownNow();
        }
    }

    private void assertRefused(String token) {
        assertThatThrownBy(() -> encryptor.decrypt(token)).as(token).isInstanceOfAny(
                MalformedTokenException.class, UnknownKeyException.class, DecryptionException.class);
    }

    private static byte[] tuple(String... elements) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        Tuple.write(List.of(elements), bytes::writeBytes);
        return bytes.toByteArray();
    }
}
