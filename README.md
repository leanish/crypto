# crypto

**Encrypt a value in one call. Change keys on a date you choose.**

A small Java library for data you store: tokens, credentials, personal details. You never touch a nonce or an
algorithm: you bring one secret, the keyset, and the library does the rest.

```java
Crypto crypto = Crypto.of(Keyset.fromJson(json));

Encryptor tokens = crypto.forPurpose("oauth-access-token");
String stored = tokens.encrypt("secret value");   // v1.k2xq9mpa.QEFCQ0RF…
String value = tokens.decrypt(stored);
```

`json` is your keyset. `Keyset.generateJson()` makes the first one; store it like any other secret.

## Why use it

- **Rotation is a date, not an incident.** Publish the next key today; it takes over at the instant you set, in every process
  that has loaded it. Tokens name their key, so old data stays readable while you keep the old key.
- **Mix-ups fail.** A token made for one purpose doesn't decrypt as another.
- **Errors tell you what to do.** The [table](docs/reference.md#errors) says what each exception means and your next step.
  None of the library's own carries a key, a plaintext or a token.
- **Standard cryptography.** AES-256-GCM and HMAC-SHA-256 from the Java runtime, checked against known answers before
  first use.

## Find a value without storing it

```java
IdGenerator userIds = crypto.idsFor("user-email");
String id = userIds.of("someone@example.com");   // a 43-character ID
```

A plain hash of an email can be guessed by trying likely ones. With an ID alone, that doesn't work: they'd need the key, or
to ask your application. With the same identifier key and domain (`user-email` here), the same value gives the same ID.
Changing the key changes the IDs. So does writing the value differently: normalize it first (`Alice@…` isn't `alice@…`).

## Know the limits

- It's for text and small values, up to 16 MiB each. Not for files, streams, passwords, signatures or key exchange.
- **Never rename a purpose** once it has data: what was encrypted under the old name stops decrypting.
- A token isn't tied to a record and doesn't expire. Someone who can write to your database can move or replay one.
- **Keep the keyset secret, and never lose it.** Whoever reads it can decrypt everything. Without a key, nobody can read what
  it encrypted, backups included.
- **A key must never encrypt more than 2³² values**, counting every process that uses it. The library can't count them for
  you: [replace it](docs/keys.md) at least once a year, and well before the limit.

## Modules

| Artifact (`io.github.leanish:…`) | Use it when | Java |
| --- | --- | --- |
| `crypto-core` | You supply the keyset | 17 |
| `crypto-secret-service` | [secret-service](https://github.com/leanish/secret-service) reads the keyset and follows its changes | 21 |

**Status:** nothing is released yet. Until then, [build it from a checkout](docs/reference.md#getting-started).

## Go deeper

- [Reference](docs/reference.md): encrypting, identifiers, digests, refresh and errors
- [Keys](docs/keys.md): the keyset, rotation, rollback and limits
- [Security](docs/security.md): what it protects from, and what it leaves to you
- [Format](docs/format.md): the exact bytes, for other languages

**Contributing:** with JDK 25, `./gradlew check`, then `./gradlew pitest`. To build `crypto-secret-service`, check out secret-service next
to this repository.

[MIT](LICENSE)
