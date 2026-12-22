/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Encrypts with the key whose turn it is, and decrypts with the one each token names. */
final class TokenCipher {

    private final List<BoundKey> newestFirst;
    private final Clock clock;

    TokenCipher(Keyset keyset, Clock clock, CipherEngine engine) {
        this.newestFirst = bind(keyset.newestFirst(), engine);
        this.clock = clock;
    }

    String encrypt(byte[] plaintext, String purpose, ContentType contentType) {
        BoundKey key = primary();
        byte[] body;
        try {
            body = key.cipher().seal(plaintext, associatedData(key.id(), purpose, contentType));
        } catch (Exception e) {
            throw cipherFailed(e);
        }
        return new Token(key.id(), body).toText();
    }

    byte[] decrypt(String text, String purpose, ContentType contentType) {
        Token token = Token.parse(text);
        KeyCipher cipher = newestFirst.stream()
                .filter(key -> key.id().equals(token.keyId()))
                .findFirst()
                .orElseThrow(() -> new UnknownKeyException("The keyset doesn't have the token's key: " + token.keyId()))
                .cipher();
        try {
            return cipher.open(token.body(), associatedData(token.keyId(), purpose, contentType));
        } catch (AuthenticationFailedException e) {
            throw new DecryptionException("The token isn't authentic for key " + token.keyId() + " and purpose " + purpose);
        } catch (Exception e) {
            throw cipherFailed(e);
        }
    }

    private BoundKey primary() {
        Instant now = clock.instant();
        return newestFirst.stream()
                .filter(key -> !key.primaryFrom().isAfter(now))
                .findFirst()
                .orElseThrow(() -> new KeyConfigurationException("No key of the keyset can encrypt yet"));
    }

    private static List<BoundKey> bind(List<EncryptionKey> keys, CipherEngine engine) {
        List<BoundKey> bound = new ArrayList<>();
        for (EncryptionKey key : keys) {
            try {
                bound.add(new BoundKey(key.id(), key.primaryFrom(), engine.forKey(key.material().bytes())));
            } catch (GeneralSecurityException | RuntimeException e) {
                throw cipherFailed(e);
            }
        }
        return List.copyOf(bound);
    }

    private static byte[] associatedData(String keyId, String purpose, ContentType contentType) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        Tuple.write(List.of("crypto-token", Token.VERSION, keyId, purpose, contentType.label()), bytes::writeBytes);
        return bytes.toByteArray();
    }

    /** Names the class only: a cipher's exception isn't this library's, so there is no telling what it quotes. */
    private static IllegalStateException cipherFailed(Exception e) {
        return new IllegalStateException("The cipher failed: " + e.getClass().getName());
    }

    private record BoundKey(String id, Instant primaryFrom, KeyCipher cipher) { }
}
