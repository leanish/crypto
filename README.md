# crypto

A Java library that encrypts values before you store them, and derives stable identifiers to look them up by.

- **Encryption** gives back the original text or bytes. Encrypting the same value twice gives different tokens, so a
  value can't be found by encrypting it again.
- **Identifiers** find a record by a value such as an email address without storing it in clear text. With the same key
  and domain, the same value always gives the same one.

The application supplies the keys, in one document, and the library takes care of nonces and algorithms. Keys rotate on
a schedule: a new one is published ahead of its activation time, and each process switches to it by its own clock, once
it has read the new document.

It is for text and small values (up to 16 MiB each, in UTF-8 for text) in an application that keeps its keys apart from
its data. It is not for files or streams, passwords, signatures or key exchange.

## Getting started

| Artifact (`io.github.leanish:…`) | What it has | Java |
| --- | --- | --- |
| `crypto-core` | Encryption, identifiers and digests with a given keyset | 17 |
| `crypto-secret-service` | The same with a keyset that [secret-service](https://github.com/leanish/secret-service) reads, following its changes | 21 |

Nothing is released yet. Until then, a Gradle build can use a checkout next to it, which needs JDK 25 to compile, with
this in `settings.gradle.kts`:

```kotlin
includeBuild("../crypto")
```

and, with `mavenCentral()` among the repositories, the dependency in `build.gradle.kts`:

```kotlin
implementation("io.github.leanish:crypto-core:0.1.0-SNAPSHOT")
```

For `crypto-secret-service`, the dependency is `io.github.leanish:crypto-secret-service:0.1.0-SNAPSHOT`, and it also
needs a checkout of secret-service next to the one of crypto.

Make a keyset, the document with the keys, once, with `Keyset.generateJson()`. Keep it in a secret store, apart from the
data. The application loads the same one each time it starts:

```java
Crypto crypto = Crypto.of(Keyset.fromJson(keysetJson));

Encryptor emails = crypto.forPurpose("user-email");
String token = emails.encrypt("alice@example.org");
String email = emails.decrypt(token);

IdGenerator emailIds = crypto.idsFor("user-email");
String id = emailIds.of("alice@example.org");         // always the same 43 characters
```

`Crypto`, `Encryptor` and `IdGenerator` are safe to share between threads.

## Encrypting

Store the whole token, unchanged. `encrypt` and `decrypt` are for text, `encryptBytes` and `decryptBytes` for bytes, and
neither pair reads what the other wrote.

A **purpose** names one kind of data, and a token made for one doesn't decrypt as another. It is a constant in the code,
of 1 to 128 characters from `a-z`, `0-9`, `.`, `_` and `-`, that starts with a letter or a digit. Never change it once
there is data, because what was encrypted under the old name stops decrypting.

Tokens have limits that callers have to know:

- **A token isn't tied to a record.** Copied to another user's row, it still decrypts there with the same key, purpose
  and content type. If that matters, put the record's id in the plaintext and, after decrypting, check that it is the
  record you expected.
- **It has no expiry, and an old one can be replayed.** A timestamp in the plaintext lets the application refuse the
  ones that are too old after decrypting them; within the time that the application accepts, they can still be replayed.
- **It shows its key's id and how long the plaintext is.** [Format](docs/format.md) has the exact length, to size a
  column.

## Looking up by identifier

Store the identifier next to the token. To find a value, compute its identifier again and search for that exact text.
The column has to compare upper and lower case as different.

- A **domain**, what `idsFor` takes, names one kind of data, and the same value has different identifiers in different
  domains. It follows the rules of a purpose, and must never change either.
- The library takes the input as it is, so normalize it first, always in the same way: `Alice@example.org` and
  `alice@example.org` have different identifiers.
- With several parts, their order and boundaries count: `of("12", "3")` and `of("1", "23")` differ.

Without the key, nobody can find the value by trying likely ones, so identifiers suit what can be guessed, such as
emails, user ids or phone numbers. They still show which values are equal, and whoever can ask the application for
identifiers can try values.

`Digests.sha256` has no key, so never use it for what can be guessed. It is for random values of 128 bits or more, such
as session tokens, and for comparing with a digest from a trusted source.

## Keys

- **Keep the keyset secret, and never lose it.** Whoever reads it can decrypt everything. Without a key, its tokens
  can't be read again, in backups either.
- **A key must never encrypt more than 2³² values**, counting every process and application that uses the same key
  material. The library can't keep that count. Replace the key at least once a year, and well before the limit.
- **Rotating means adding a key, not replacing the document.** Give the new one a `primaryFrom`, the instant when it
  takes over, in the future, and leave the others where they are. Old tokens go on decrypting with their own key, and
  nothing encrypts them again.
- **Never remove a key while something encrypted with it may have to be read.**
- **The key for identifiers doesn't rotate.** Leave it as it is when you rotate the others: changing it changes every
  identifier, so the stored ones have to be computed again.

Read [Keys](docs/keys.md) before the first rotation: it has the document, the steps, how long to wait and how to go
back.

`Crypto` keeps the keyset it was made with. After a change to the document, make another `Crypto` from it, or let
`SecretCrypto` do it.

### With secret-service

```java
SecretCrypto crypto = SecretCrypto.of(secrets, "crypto.keyset");

Encryptor emails = crypto.forPurpose("user-email");
```

The property holds the keyset or a reference to a stored one, and is read once, here. A keyset in the property itself
never changes for this `SecretCrypto`. A stored one is read by the first operation, or before it by a refresh by name,
always in its current version, and again:

- on the next operation once 5 minutes have passed (`refreshInterval`), to get new keys, schedule changes and removals;
- when a well-formed token names a key it doesn't have. Tokens can cause this extra read once every 30 seconds
  (`missRefreshInterval`), or sooner if the clock goes back, which bounds what made-up ones cost. In between, a token
  with an unknown key fails without it. The extra read waits for one under way, if there is one.

Those are the defaults; `SecretCrypto.Options` changes them.

If the service has a `minRefetchInterval`, these reads can get the last answer again instead of asking the store.

If a timed read fails, or the new document isn't a valid keyset, the last valid one stays in use, if there is one. The
problem with the document is logged without its keys. So a process stops using a removed key once it has read a valid
document without it. Operations that had already started may still finish with the earlier one.

## Errors

| Exception | What happened | What to do |
| --- | --- | --- |
| `KeyConfigurationException` | The keyset is invalid, or has no key for this operation now | Fix the keyset |
| `MalformedTokenException` | The input isn't a token, or its plaintext isn't valid text | Reject it |
| `UnknownKeyException` | The keyset doesn't have the token's key: the keyset is out of date, the key was removed, or the token is made up | Load the current keyset, if this one may be out of date; otherwise reject it |
| `DecryptionException` | The token was altered, or made with another key, purpose or content type | Reject it |

They extend `CryptoException`, which is unchecked, and never carry keys, plaintexts or tokens. An invalid purpose or
domain, text that isn't valid Unicode, an identifier without parts or a value that is too long is an
`IllegalArgumentException`. `IllegalStateException` means that the Java runtime's cryptography failed. With
`SecretCrypto`, what the store throws can arrive too, directly or as a suppressed exception (when the extra read for an
unknown key failed, for example), so a store's exceptions must never carry the keyset.

Never use a token as plaintext because it failed to decrypt. If tokens come from outside, watch the rate of
`DecryptionException` and limit requests.

## More

- [Keys](docs/keys.md): the keyset, rotation, rollback and limits.
- [Security](docs/security.md): what the library protects from and what is left to the deployment.
- [Format](docs/format.md): the exact bytes, for reading or writing tokens from another language.

## Development

`./gradlew check` runs the tests, Checkstyle, Spotless and the coverage check, and `./gradlew pitest` mutation testing.
They need JDK 25. Check out [secret-service](https://github.com/leanish/secret-service) next to this repository to build
`crypto-secret-service` too.

## License

[MIT](LICENSE)
