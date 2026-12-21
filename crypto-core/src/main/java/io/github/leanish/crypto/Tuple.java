/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.Consumer;

/** Encodes a list of texts so that different lists never give the same bytes: each text goes after its length. */
final class Tuple {

    private Tuple() { }

    static void write(List<String> elements, Consumer<byte[]> output) {
        for (String element : elements) {
            byte[] utf8 = Utf8.encode(element);
            output.accept(ByteBuffer.allocate(Integer.BYTES).putInt(utf8.length).array());
            output.accept(utf8);
        }
    }
}
