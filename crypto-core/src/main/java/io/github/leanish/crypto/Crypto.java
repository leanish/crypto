/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;

/** Encrypts data and derives identifiers with the keys of one keyset. Immutable and safe for concurrent use. */
public final class Crypto {

    private final TokenCipher tokenCipher;
    private final Optional<IdKey> idKey;

    private Crypto(TokenCipher tokenCipher, Optional<IdKey> idKey) {
        this.tokenCipher = tokenCipher;
        this.idKey = idKey;
    }

    /**
     * Uses the keys of a keyset. By the system's clock, it encrypts with the one whose {@code primaryFrom} arrived last. It
     * decrypts with the one that the token names, whatever its {@code primaryFrom}.
     *
     * @throws IllegalStateException when the Java runtime's cryptography doesn't work
     */
    public static Crypto of(Keyset keyset) {
        return of(keyset, Clock.systemUTC());
    }

    /**
     * Uses the keys of a keyset as {@link #of(Keyset)} does, but by the given clock, which decides only which key encrypts.
     *
     * @throws IllegalStateException when the Java runtime's cryptography doesn't work
     */
    public static Crypto of(Keyset keyset, Clock clock) {
        Objects.requireNonNull(keyset, "keyset");
        Objects.requireNonNull(clock, "clock");
        return of(keyset, clock, JcaCipherEngine.create());
    }

    static Crypto of(Keyset keyset, Clock clock, CipherEngine engine) {
        SelfTest.run(engine);
        return new Crypto(new TokenCipher(keyset, clock, engine), keyset.idKey());
    }

    /**
     * Encrypts and decrypts one kind of data, such as {@code "oauth-access-token"}. What is encrypted for a purpose doesn't
     * decrypt for another one, so a purpose can't change once there is data.
     *
     * @param purpose 1 to 128 characters from a-z, 0-9, dot, underscore and hyphen, starting with a letter or a digit
     * @throws IllegalArgumentException when the purpose isn't like that
     */
    public Encryptor forPurpose(String purpose) {
        return new PurposeEncryptor(tokenCipher, requireValidName(purpose));
    }

    /**
     * Derives identifiers for one kind of data, such as {@code "user-email"}. The same data has different identifiers in
     * different domains.
     *
     * @param domain a name with the same rules as a purpose
     * @throws IllegalArgumentException when the domain isn't like that
     * @throws KeyConfigurationException when the keyset has no key for identifiers
     */
    public IdGenerator idsFor(String domain) {
        requireValidName(domain);
        IdKey key = idKey.orElseThrow(() -> new KeyConfigurationException("The keyset has no key for identifiers"));
        return new HmacIdGenerator(key.material(), domain);
    }

    /**
     * Checks a name as {@link #forPurpose} and {@link #idsFor} do, for code that doesn't have a keyset yet.
     *
     * @return the name
     * @throws IllegalArgumentException when it can't be a purpose or a domain
     */
    public static String requireValidName(String name) {
        return Names.requireValid(Objects.requireNonNull(name, "name"));
    }

    /**
     * Checks that a text has the format of a token, for code that doesn't have a keyset yet. It may still not decrypt.
     *
     * @return the token
     * @throws MalformedTokenException when it doesn't
     */
    public static String requireWellFormed(String token) {
        Token.parse(token);
        return token;
    }
}
