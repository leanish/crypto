/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

/**
 * Encrypts and decrypts one kind of data. Safe for concurrent use.
 *
 * <p>A token decrypts for as long as its key is in the keyset. It has no expiry, and it isn't tied to the record it was made
 * for: it decrypts wherever the purpose and the kind of content, text or bytes, are the same.
 *
 * <p>Each encryption uses a new random nonce, so the same plaintext gives a different token each time. That holds while its
 * key is within its limit of 2<sup>32</sup> encryptions, which this library doesn't count.
 */
public interface Encryptor {

    /**
     * Encrypts a text of at most 16 MiB in UTF-8 with the current key.
     *
     * @throws IllegalArgumentException when the text is too long or has an unpaired surrogate
     * @throws KeyConfigurationException when no key can encrypt yet
     */
    String encrypt(String plaintext);

    /**
     * Decrypts what {@link #encrypt} returned.
     *
     * @throws MalformedTokenException when it isn't a token, or its plaintext isn't UTF-8
     * @throws UnknownKeyException when its key isn't in the keyset
     * @throws DecryptionException when it isn't authentic
     */
    String decrypt(String token);

    /**
     * Encrypts at most 16 MiB with the current key.
     *
     * @throws IllegalArgumentException when there are too many bytes
     * @throws KeyConfigurationException when no key can encrypt yet
     */
    String encryptBytes(byte[] plaintext);

    /**
     * Decrypts what {@link #encryptBytes} returned.
     *
     * @throws MalformedTokenException when it isn't a token
     * @throws UnknownKeyException when its key isn't in the keyset
     * @throws DecryptionException when it isn't authentic
     */
    byte[] decryptBytes(String token);
}
