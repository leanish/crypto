# crypto

A Java library to encrypt data before storing it, under keys that rotate on a schedule, and to derive identifiers from
data without revealing it.

- One call to encrypt and one to decrypt. Callers never handle nonces, algorithms or keys.
- Each ciphertext names its key and is bound to its purpose: a token made for one kind of data doesn't decrypt as another.
- A new key is published ahead of time and takes over at a set instant, which gives every process time to get it before
  any of them encrypts with it.
- Each error is one condition with one response.

It is for text and small values (up to 16 MiB each), not for files or streams, passwords, signatures or key exchange.

## Modules

| Artifact (`io.github.leanish:…`) | What it has | Java |
| --- | --- | --- |
| `crypto-core` | Encryption, identifiers and digests with a given keyset | 17 |
| `crypto-secret-service` | The same with a keyset that [secret-service](https://github.com/leanish/secret-service) reads, following its changes | 21 |

Nothing is released yet.

## Usage

```java
Crypto crypto = Crypto.of(Keyset.fromJson(json));

Encryptor tokens = crypto.forPurpose("oauth-access-token");
String stored = tokens.encrypt("secret value");   // v1.k2xq9mpa.QEFCQ0RF…
String value = tokens.decrypt(stored);
```

`Keyset.generateJson()` makes a first keyset. [Keys](docs/keys.md) explains the document, how to rotate, and how long a key
can be used.

A purpose is a constant in the code. Never change it once there is data, because what was encrypted under the old name
stops decrypting.

Tokens have limits that callers have to know:

- A token isn't tied to a record: moved to another one with the same purpose and kind of content (text or bytes), it
  decrypts there.
- It has no expiry, and an old one can be replayed. A timestamp in the plaintext lets the application refuse the ones that
  are too old after decrypting them; within the time it accepts, they can still be replayed.
- Never use a token as plaintext because it failed to decrypt.

### Errors

| Exception | What happened | What to do |
| --- | --- | --- |
| `KeyConfigurationException` | The keyset is invalid, or has no key for this operation now | Fix the keyset |
| `MalformedTokenException` | The input isn't a token | Reject it |
| `UnknownKeyException` | The keyset doesn't have the token's key | Load the current keyset (`SecretCrypto` does) |
| `DecryptionException` | The token was altered, or made with another key, purpose or content type | Treat it as altered |

They extend `CryptoException` and never carry keys, plaintexts or tokens. `IllegalStateException` means that the Java
runtime's cryptography failed. If tokens come from outside, watch the rate of `DecryptionException` and limit requests.

### With secret-service

```java
SecretCrypto crypto = SecretCrypto.of(secrets, "crypto.keyset");

Encryptor tokens = crypto.forPurpose("oauth-access-token");
```

The property holds the keyset or a reference to a stored one. The first operation reads it, and operations read it again:

- every 5 minutes (`refreshInterval`), to get new keys, schedule changes and removals;
- when a token names a key it doesn't have. Tokens can ask for this once every 30 seconds (`missRefreshInterval`) and once
  each time the clock goes back, so that made-up ones can't flood the store. While another read is under way, these wait
  for it, and then follow one another.

If the service has a `minRefetchInterval`, these reads can get the last answer again instead of asking the store.

A new document that isn't a valid keyset is logged, without its content, and the last valid one stays in use. So a process
stops using a removed key once it has read a valid document without it. Operations that had already started may still
finish with the earlier one.

### Identifiers and digests

```java
IdGenerator userIds = crypto.idsFor("user-email");
String id = userIds.of("someone@example.com");   // always the same 43 characters
```

Use these for anything that can be guessed, such as emails, user ids or phone numbers: without the key, nobody can find the
value by trying likely ones. They still show which values are equal, and whoever can ask the application for identifiers
can try values. `of("12", "3")` and `of("1", "23")` differ.

`Digests.sha256` is for random values of 128 bits or more, such as session tokens, and for comparing with a digest from a
trusted source.

## More

- [Keys](docs/keys.md): the keyset, rotation, rollback and limits.
- [Security](docs/security.md): what the library protects from and what is left to the deployment.
- [Format](docs/format.md): the exact bytes, for reading or writing tokens from another language.

## Development

`./gradlew check` runs the tests, Checkstyle, Spotless and the coverage check, and `./gradlew pitest` mutation testing. Check
out [secret-service](https://github.com/leanish/secret-service) next to this repository to build `crypto-secret-service`
too.

## License

[MIT](LICENSE)
