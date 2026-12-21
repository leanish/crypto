/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/** Converts between text and UTF-8 without replacing what can't be converted. */
final class Utf8 {

    private Utf8() { }

    static byte[] encode(String text) {
        return encode(text, Integer.MAX_VALUE);
    }

    /**
     * The text in UTF-8.
     *
     * @throws IllegalArgumentException when it is longer than the maximum or has an unpaired surrogate
     */
    static byte[] encode(String text, int maxBytes) {
        if (length(text) > maxBytes) {
            throw new IllegalArgumentException("The text has more than " + maxBytes + " bytes in UTF-8");
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** Empty when the bytes aren't valid UTF-8. */
    static Optional<String> decode(byte[] bytes) {
        try {
            return Optional.of(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
        } catch (CharacterCodingException e) {
            return Optional.empty();
        }
    }

    /** How many bytes a text has in UTF-8, which may be more than fit in an array. */
    static long length(CharSequence text) {
        long length = 0;
        for (int i = 0; i < text.length(); i++) {
            char unit = text.charAt(i);
            if (unit < 0x80) {
                length++;
            } else if (unit < 0x800) {
                length += 2;
            } else if (!Character.isSurrogate(unit)) {
                length += 3;
            } else if (isPair(text, i)) {
                length += 4;
                i++;
            } else {
                throw new IllegalArgumentException("The text has an unpaired surrogate");
            }
        }
        return length;
    }

    private static boolean isPair(CharSequence text, int start) {
        return start + 1 < text.length() && Character.isSurrogatePair(text.charAt(start), text.charAt(start + 1));
    }
}
