/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class KeysetTest {

    private static final String A = Keysets.material('a');
    private static final String B = Keysets.material('b');
    private static final String VALID = """
            { "version": 1,
              "encryption": { "keys": {
                "a": { "material": "%s", "primaryFrom": "2025-12-01T00:00:00Z" },
                "b": { "material": "%s", "primaryFrom": "2026-12-01T00:00:00Z" } } },
              "ids": { "primary": "i", "keys": { "i": "%s" } } }
            """.formatted(A, B, Keysets.material('i'));

    @Test
    void showsOnlyIds() {
        assertThat(Keyset.fromJson(VALID)).hasToString("Keyset[encryption=[b, a], ids=[i]]");
        assertThat(KeyMaterial.parse(A).orElseThrow()).hasToString("***");
    }

    @Test
    void worksWithoutAKeyForIdentifiers() {
        Crypto crypto = Crypto.of(Keyset.fromJson(VALID.replaceAll(",\\s*\"ids\".*", " }")));

        assertThat(crypto.forPurpose("test").encrypt("abc")).startsWith("v1.");
        assertThatThrownBy(() -> crypto.idsFor("test")).isInstanceOf(KeyConfigurationException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "null", "1", "[]", "{", "{}", "not json", "{\"version\": 1}"})
    void refusesDocumentsThatAreNotKeysets(String json) {
        assertInvalid(json);
    }

    @ParameterizedTest
    @CsvSource(quoteCharacter = '`', delimiter = '|', value = {
        "\"version\": 1             | \"version\": 2",
        "\"version\": 1             | \"version\": 1.0",
        "\"version\": 1             | \"version\": \"1\"",
        "\"version\": 1             | \"version\": null",
        "\"version\": 1             | \"version\": 4294967297",
        "\"version\": 1,            | ``",
        "\"version\": 1             | \"version\": 1, \"version\": 1",
        "\"version\": 1             | \"version\": 1, \"surprise\": 1",
        "\"version\": 1             | \"version\": 1, \"SECRET\": 1",
        "\"encryption\"             | \"encrypting\"",
        "\"encryption\": {          | \"encryption\": { \"surprise\": 1, ",
        "\"primary\": \"i\"         | \"primary\": \"a\"",
        "\"primary\": \"i\"         | \"primary\": 1",
        "\"primary\": \"i\",        | ``",
        "\"primary\": \"i\"         | \"primary\": \"i\", \"primary\": \"i\"",
        "\"a\": {                   | \"\": {",
        "\"a\": {                   | \"A\": {",
        "\"a\": {                   | \"0123456789abcdefg\": {",
        "\"a\": {                   | \"b\": {",
        "\"a\": {                   | \"i\": {",
        "\"a\": {                   | \"a\": { \"surprise\": 1, ",
        "2025-12-01T00:00:00Z       | 2026-12-01T00:00:00Z",
        "2025-12-01T00:00:00Z       | 2026-12-01T00:00:00.000Z",
        "\"2025-12-01T00:00:00Z\"   | 1764547200",
        "\"2025-12-01T00:00:00Z\"   | null",
    })
    void refusesAChangeOf(String part, String change) {
        assertThat(VALID).contains(part);

        assertInvalid(VALID.replaceFirst(Pattern.quote(part), Matcher.quoteReplacement(change)));
    }

    @Test
    void refusesOtherShapes() {
        String ids = VALID.substring(VALID.indexOf("\"ids\""), VALID.lastIndexOf('}'));
        assertInvalid(VALID.replace(ids, "\"ids\": null"));
        assertInvalid(VALID.replace(ids, "\"ids\": []"));
        assertInvalid(VALID.replace(ids, "\"ids\": { \"primary\": \"i\", \"keys\": {} }"));
        assertInvalid(VALID.replace(ids, "\"ids\": { \"primary\": \"i\", \"keys\": [\"i\"] }"));
        assertInvalid(VALID.replace("{ \"i\":", "{ \"j\": \"" + Keysets.material('j') + "\", \"i\":"));
        assertInvalid("{ \"version\": 1, \"encryption\": { \"keys\": {} } }");
        assertInvalid("{ \"version\": 1, \"encryption\": { \"keys\": [] } }");
        assertInvalid("{ \"version\": 1, \"encryption\": [] }");
        assertInvalid("{ \"version\": 1, \"encryption\": { \"keys\": { \"a\": \"" + A + "\" } } }");
        assertInvalid(VALID + "{}");
    }

    @Test
    void refusesOtherMaterial() {
        assertInvalid(VALID.replace(A, B));
        assertInvalid(VALID.replace(A, Keysets.material('i')));
        assertInvalid(VALID.replace(A, A + "="));
        assertInvalid(VALID.replace(A, A.substring(1)));
        assertInvalid(VALID.replace(A, A + "YQ"));
        assertInvalid(VALID.replace(A, A.substring(0, 42) + "F"));
        assertInvalid(VALID.replace(A, "+" + A.substring(1)));
        assertInvalid(VALID.replace(A, ""));
        assertInvalid(VALID.replace("\"" + A + "\"", "[\"" + A + "\"]"));
        assertInvalid(VALID.replace("\"material\": \"" + A + "\",", ""));
        assertInvalid(VALID.replace(", \"primaryFrom\": \"2025-12-01T00:00:00Z\"", ""));
        assertInvalid(VALID.replace("\"" + Keysets.material('i') + "\"", "1"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "2025-12-01T00:00:00+00:00", "2025-12-01T01:00:00+01:00", "2025-12-01T00:00:00", "2025-12-01t00:00:00Z",
        "2025-12-01T00:00:00z", "2025-12-31T23:59:60Z", "2025-12-01T24:00:00Z", "2025-02-30T00:00:00Z",
        "2025-13-01T00:00:00Z", "25-12-01T00:00:00Z", "12025-12-01T00:00:00Z", "+2025-12-01T00:00:00Z",
        "2025-12-01T00:00:00.0123456789Z", "2025-12-01T00:00:00.Z", "2025-12-01T00:00Z", "2025-12-01T00:60:00Z",
        " 2025-12-01T00:00:00Z", "2025-12-01", "now", ""
    })
    void refusesOtherInstants(String instant) {
        assertInvalid(VALID.replace("2025-12-01T00:00:00Z", instant));
    }

    @ParameterizedTest
    @ValueSource(strings = {"2024-02-29T23:59:59Z", "2025-12-01T00:00:00.1Z", "2025-12-01T00:00:00.123456789Z", "9999-12-31T00:00:00Z"})
    void acceptsAnyInstantInUtc(String instant) {
        Keyset keyset = Keyset.fromJson(VALID.replace("2025-12-01T00:00:00Z", instant));

        assertThat(keyset.newestFirst()).extracting(EncryptionKey::primaryFrom).contains(Instant.parse(instant));
    }

    @Test
    void generatesKeysetsThatWorkAtOnce() {
        String json = Keyset.generateJson();

        Crypto crypto = Crypto.of(Keyset.fromJson(json));

        Encryptor encryptor = crypto.forPurpose("test");
        assertThat(encryptor.decrypt(encryptor.encrypt("abc"))).isEqualTo("abc");
        assertThat(crypto.idsFor("test").of("abc")).hasSize(43);
        Keyset first = Keyset.fromJson(json);
        Keyset second = Keyset.fromJson(Keyset.generateJson());
        assertThat(first.newestFirst()).singleElement().extracting(EncryptionKey::id).asString().hasSize(8);
        assertThat(first.newestFirst().get(0).id()).isNotEqualTo(second.newestFirst().get(0).id());
        assertThat(first.newestFirst().get(0).material()).isNotEqualTo(second.newestFirst().get(0).material());
        assertThat(first.idKey().orElseThrow().material()).isNotEqualTo(second.idKey().orElseThrow().material());
    }

    @Test
    void drawsAgainWhenBothKeysWouldBeEqual() {
        KeysetGenerator generator = new KeysetGenerator(new RepeatingRandom(List.of(1, 1, 1, 2)));

        Keyset keyset = Keyset.fromJson(generator.generate(Instant.parse("2026-06-01T12:00:00.123456Z")));

        assertThat(keyset).hasToString("Keyset[encryption=[bbbbbbbb], ids=[cccccccc]]");
        assertThat(keyset.newestFirst().get(0).primaryFrom()).isEqualTo("2026-06-01T12:00:00.123456Z");
        assertThat(keyset.newestFirst().get(0).material()).isNotEqualTo(keyset.idKey().orElseThrow().material());
    }

    @Test
    void rejectsNull() {
        assertThatNullPointerException().isThrownBy(() -> Keyset.fromJson(null));
    }

    private static void assertInvalid(String json) {
        assertThatThrownBy(() -> Keyset.fromJson(json)).as(json).isInstanceOf(KeyConfigurationException.class)
                .hasNoCause()
                .hasMessageStartingWith("The keyset is invalid: ")
                .hasMessageNotContainingAny(A, B, "SECRET", "surprise", "not json", "+01:00");
    }

    /** Draws each value of a list for a whole id or material, and the last one from then on. */
    private static final class RepeatingRandom extends SecureRandom {

        private static final long serialVersionUID = 1L;

        private final transient Deque<Integer> ids;
        private final transient Deque<Integer> materials;

        RepeatingRandom(List<Integer> values) {
            this.ids = new ArrayDeque<>(values);
            this.materials = new ArrayDeque<>(values);
        }

        @Override
        public IntStream ints(long size, int origin, int bound) {
            int value = next(ids);
            return IntStream.generate(() -> value).limit(size);
        }

        @Override
        public void nextBytes(byte[] bytes) {
            Arrays.fill(bytes, (byte) next(materials));
        }

        private static int next(Deque<Integer> values) {
            return values.size() == 1 ? values.element() : values.remove();
        }
    }
}
