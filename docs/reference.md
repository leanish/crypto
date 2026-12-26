# crypto reference

What an integration needs to know. New here? Start with the [README](../README.md).

## Getting started

| Artifact (`io.github.leanish:…`) | What it has | Java |
| --- | --- | --- |
| `crypto-core` | Encryption, identifiers and digests with a given keyset | 17 |
| `crypto-secret-service` | The same, with a keyset that [secret-service](https://github.com/leanish/secret-service) reads, following its changes | 21 |

Nothing is released yet. Until then, a Gradle build can use a checkout next to it, which needs JDK 25 to compile. In `settings.gradle.kts`:

```kotlin
includeBuild("../crypto")
```

and in `build.gradle.kts`, with `mavenCentral()` among the repositories:

```kotlin
implementation("io.github.leanish:crypto-core:0.1.0-SNAPSHOT")
```

For `crypto-secret-service`, change the artifact's name, and add a checkout of secret-service next to the one of crypto.

Make a keyset once, with `Keyset.generateJson()`, and keep it in a secret store, apart from the data. The application loads the same one each time it starts:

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

Store the whole token, unchanged. Encrypting the same value again gives a different token, so look values up by [identifier](#looking-up-by-identifier) instead. `encrypt` and `decrypt` are for text, `encryptBytes` and `decryptBytes` for bytes, and neither pair reads what the other wrote.

**A purpose names one kind of data,** and a token made for one doesn't decrypt as another. It is a constant in the code, of 1 to 128 characters from `a-z`, `0-9`, `.`, `_` and `-`, that starts with a letter or a digit. Never change it once there is data: what was encrypted under the old name stops decrypting.

What a token doesn't do for you:

- **It isn't tied to a record.** Copied to another user's row, it still decrypts there with the same key, purpose and content type. If that matters, put the record's id in the plaintext, and check it after decrypting.
- **It doesn't expire, and an old one can be replayed.** With a timestamp in the plaintext, the application can refuse the ones that are too old. Within the time it accepts, they can still be replayed.
- **It shows its key's id and how long the plaintext is.** [Format](format.md) has the exact length, to size a column.

## Looking up by identifier

With the same key and domain, the same value always gives the same identifier. Store it next to the token. To find a value, compute its identifier again and search for that exact text, in a column that tells upper from lower case.

- **A domain,** what `idsFor` takes, names one kind of data, and the same value has different identifiers in different domains. It follows the rules of a purpose, and must never change either.
- **Normalize the input first,** always in the same way: the library takes it as it is, so `Alice@example.org` and `alice@example.org` have different identifiers.
- **With several parts, order and boundaries count:** `of("12", "3")` and `of("1", "23")` differ.

An identifier alone doesn't let anyone find the value by trying likely ones, so it suits what can be guessed, such as emails, user ids or phone numbers. It still shows which values are equal. Whoever can ask the application for identifiers can try values, so limit who can.

**`Digests.sha256` has no key, so never use it for what can be guessed.** It is for random values of 128 bits or more, such as session tokens, and for comparing with a digest from a trusted source.

## Keys

- **Keep the keyset secret, and never lose it.** Whoever reads it can decrypt every token of its keys. Without a key, its tokens can't be read again, in backups either.
- **Rotating means adding a key, not replacing the document.** Give the new one a `primaryFrom`, the instant when it takes over, in the future. Old tokens go on decrypting with their own key, and nothing encrypts them again.
- **Replace the encryption key at least once a year,** and well before it has encrypted [2³² values](keys.md#limits), a count that the library can't keep.
- **Never remove a key while something encrypted with it may have to be read,** and leave [the key for identifiers](keys.md#the-key-for-identifiers) as it is.

[Keys](keys.md) has the document, the steps, how long to wait and how to go back.

`Crypto` keeps the keyset it was made with. After a change to the document, make another `Crypto` from it, or let `SecretCrypto` do it.

### With secret-service

```java
SecretCrypto crypto = SecretCrypto.of(secrets, "crypto.keyset");

Encryptor emails = crypto.forPurpose("user-email");
```

The property holds the keyset or a reference to a stored one, and is read once, here. A keyset in the property itself never changes for this `SecretCrypto`. A stored one is read by the first operation, or before it by `secrets.updateLatest(name)`, with its name in the store, always in its current version, and again:

- **every 5 minutes** (`refreshInterval`), or a little earlier, on an operation, to get new keys, schedule changes and removals;
- **when a well-formed token names a key it doesn't have,** to try once more, at most once every 30 seconds (`missRefreshInterval`), or sooner if the clock goes back, which bounds what made-up tokens cost. In between, such a token fails without this extra read. An extra read waits for any other read already under way.

`SecretCrypto.Options` changes both times.

**A malformed token is checked after getting the keyset,** so it can cause the first read or a timed one, but never an extra one. If there is no keyset to use, at the start or once the store has failed for too long, the error is about that instead of `MalformedTokenException`. Only `crypto-core` knows the format: checking it earlier, from `crypto-secret-service`, would take one more public method.

**If a timed read fails,** the last keyset stays in use until an hour after it was last read, by the service's clock and its [rule for when it goes back](https://github.com/leanish/secret-service/blob/main/docs/reference.md#by-time). Then operations fail with the store's error until a read works. secret-service logs both moments, and its `lifecycleListener` can raise an alarm. Its `maxAgeIfError` changes the hour: raise it if your `refreshInterval` is an hour or more.

**If the new document isn't a valid keyset,** the last valid one stays in use, if there is one, with no time limit. It is logged, without its keys.

**A process stops using a removed key** once it has read a valid document without it. Operations that had already started may still finish with the earlier one.

## Errors

| Exception | What happened | What to do |
| --- | --- | --- |
| `KeyConfigurationException` | The keyset is invalid, or has no key for this operation now | Fix the keyset |
| `MalformedTokenException` | The input isn't a token, or its plaintext isn't valid text | Reject it |
| `UnknownKeyException` | The keyset doesn't have the token's key: the keyset is out of date, the key was removed, or the token is made up | Load the current keyset, if this one may be out of date; otherwise reject it |
| `DecryptionException` | The token was altered, or made for another purpose or content type, or with another key under the same id | Reject it |
| `IllegalArgumentException` | An invalid purpose or domain, text that isn't valid Unicode, an identifier without parts, or a value that is too long | Fix the call |
| `IllegalStateException` | The Java runtime's cryptography failed, or the property of a `SecretCrypto` has no value | Check the runtime or the property |

The first four extend `CryptoException`, which is unchecked, and never carry keys, plaintexts or tokens. With `SecretCrypto`, what the store throws can arrive too, directly, or suppressed in an `UnknownKeyException` when the extra read for that key failed, so a store's exceptions must never carry the keyset. If that read worked but its keyset was rejected, the `UnknownKeyException` carries the reason instead, also suppressed.

**Never use a token as plaintext because it failed to decrypt.** If tokens come from outside, watch the rate of `DecryptionException` and limit requests.
