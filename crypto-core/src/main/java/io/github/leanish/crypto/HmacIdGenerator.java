/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.util.List;
import java.util.stream.Stream;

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
        if (parts.length == 0) {
            throw new IllegalArgumentException("An identifier needs at least one part");
        }
        List<String> elements = Stream.concat(Stream.of("crypto-id", domain), Stream.of(parts)).toList();
        return Base64Url.encode(Hmac.sha256(key.bytes(), output -> Tuple.write(elements, output)));
    }
}
