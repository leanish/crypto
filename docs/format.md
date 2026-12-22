# Format, version 1

## Tokens

```
token = "v1" "." keyId "." base64url( nonce ‖ ciphertext ‖ tag )
```

- `keyId` is 1 to 16 characters from `a-z` and `0-9`.
- AES-256-GCM, with a random nonce of 12 bytes and a tag of 16.
- The associated data is `T("crypto-token", "v1", keyId, purpose, contentType)`, where `contentType` is `text` or `bytes`.
- Text is encrypted as UTF-8.
- Base64URL ([RFC 4648](https://www.rfc-editor.org/rfc/rfc4648), section 5) without padding, and with the unused last bits
  at zero. A reader refuses any other spelling.
- A plaintext has at most 16 MiB. A token of `n` bytes of plaintext has `4 + length(keyId) + ⌈4 × (28 + n) / 3⌉` characters:
  50 for an empty one with an 8-character key id.

`T` joins texts so that different lists never give the same bytes: for each one, the length of its UTF-8 as 4 bytes, the most
significant first, and then the UTF-8.

The key id is visible on purpose. It tells which key to use and which tokens are still under an old one. Until the token is
authenticated it is only what the token claims. Whoever sees tokens can tell which ones name the same key, and how many
bytes each plaintext has.

## Identifiers

```
id = base64url( HMAC-SHA-256( key, T("crypto-id", domain, part₁, …, partₙ) ) )
```

The Base64URL is the one of tokens, without padding, so an identifier has 43 characters. `Digests.sha256(text)` is the
Base64URL of the SHA-256 of the UTF-8.

## Known answers

[known-answers.json](../crypto-core/src/test/resources/known-answers.json) has tokens with their key, nonce and associated
data, identifiers with their input, and digests. [known-answers.mjs](../scripts/known-answers.mjs) computes them with Node's
cryptography and shares nothing with the library. The tests check the library against them.

## Another implementation of AES-GCM

The library uses the JDK's AES-GCM behind an internal interface, `CipherEngine`, that seals and opens the body of a token.
[Tink](https://developers.google.com/tink) could be added behind it in a module of its own, with the same format and so
without migrating data:

- with Tink's AES-GCM in its `NO_PREFIX` variant, which gives the same `nonce ‖ ciphertext ‖ tag`;
- chosen in code, never found on the classpath, so that only who adds the module gets Tink's dependencies;
- after making sure that it can tell a wrong tag from any other failure, because Tink reports both as one exception.

It would have the same [limit per key](keys.md#limits). Algorithms with longer nonces, which practically remove the limit,
need a new version of the format.
