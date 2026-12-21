/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Utf8Test {

    @ParameterizedTest
    @ValueSource(strings = {"", "\u007F", "\u0080", "\u07FF", "\u0800", "\uD7FF", "\uE000", "\uFFFF", "🔑", "a🔑é渡"})
    void countsTheBytesOfText(String text) {
        assertThat(Utf8.length(text)).isEqualTo(text.getBytes(StandardCharsets.UTF_8).length);
    }

    @Test
    void countsMoreBytesThanAnArrayHolds() {
        assertThat(Utf8.length(new Repeated('渡', 800_000_000))).isEqualTo(2_400_000_000L);
    }

    @Test
    void onlyDecodesUtf8() {
        assertThat(Utf8.decode("a🔑".getBytes(StandardCharsets.UTF_8))).contains("a🔑");
        assertThat(Utf8.decode(new byte[] {(byte) 0xC0, (byte) 0x80})).isEmpty();
        assertThat(Utf8.decode(new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80})).isEmpty();
    }

    private record Repeated(char character, int length) implements CharSequence {

        @Override
        public char charAt(int index) {
            return character;
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            throw new UnsupportedOperationException();
        }
    }
}
