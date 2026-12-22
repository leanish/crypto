/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.ArrayList;
import java.util.List;

/** Derives the identifiers of one domain. */
final class HmacIdGenerator implements IdGenerator {

    private final KeyMaterial key;
    private final String domain;

    HmacIdGenerator(KeyMaterial key, String domain) {
        this.key = key;
        this.domain = domain;
    }

    @Override
    public String of(String... parts) {
        List<String> given = List.of(parts);
        if (given.isEmpty()) {
            throw new IllegalArgumentException("An identifier needs at least one part");
        }
        List<byte[]> input = new ArrayList<>();
        Tuple.write(List.of("crypto-id", domain), input::add);
        Tuple.write(given, input::add);
        return Base64Url.encode(Hmac.sha256(key.bytes(), input));
    }
}
