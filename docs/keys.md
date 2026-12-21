# Keys

## The keyset

```json
{
  "version": 1,
  "encryption": { "keys": {
      "a71bz0qe": { "material": "<32 bytes>", "primaryFrom": "2025-12-01T00:00:00Z" },
      "k2xq9mpa": { "material": "<32 bytes>", "primaryFrom": "2026-12-01T00:00:00Z" } } },
  "ids": { "primary": "m4hd2kc8", "keys": { "m4hd2kc8": "<32 bytes>" } }
}
```

- `encryption` has one or more keys. Each encryption uses the one with the latest `primaryFrom` that isn't in the future.
  Decryption uses the key that the token names, whatever its `primaryFrom`.
- `ids` is optional and has exactly one key.
- A key id is 1 to 16 characters from `a-z` and `0-9`. It is public, so it must not say anything about the key. An id
  belongs to one key forever: never give it to another, not even after removing the first.
- The material is 32 random bytes in Base64URL without padding. Every key has its own.
- `primaryFrom` is in UTC, always ends in `Z`, and no two keys share one.

Anything else in the document is refused, repeated or unknown fields included. `Keyset.generateJson()` writes a keyset with
one key in each section.

The document is a secret: whoever reads it can decrypt everything.

## Rotating the encryption key

1. Add a new key to the existing document, with a `primaryFrom` in the future. To get one, take the encryption key of
   `Keyset.generateJson()`, and check that its id was never used before. Leave `ids` as it is.
2. At that instant each process starts to encrypt with it, by its own clock.
3. If the old key has to go, decrypt and encrypt again what is still under it. Its tokens start with `v1.<key id>.`, so a
   query finds them.
4. Repeat the query after a while, to catch late writes, and remove the key.

Leave plenty of time before `primaryFrom`: more than `refreshInterval`, secret-service's `minRefetchInterval`, the store's
latency and the clocks' differences together. A day is a good default. Check it where the document is published, because the
library can't know when that was. A process that couldn't read the new document keeps encrypting with the old key, which
works while that key is there, and fails to read tokens of the new key until the store answers.

Removing a key isn't part of rotating. Once it's removed, every token under it fails with `UnknownKeyException`, in backups
too, until the key is back. Keep it for as long as any copy of its data has to be readable.

## Going back

Move the newer key's `primaryFrom` into the future, or give an older key a later one. Processes switch as they read the
document. Keep every key that may have encrypted something: restoring an older version of the document is safe only if it
has them all.

A postponed key takes over again when its new instant arrives. Remove a compromised key instead of postponing it.

## Limits

- **Replace the encryption key at least once a year, and well before it has encrypted 2³² values**, for example at half of
  that. The count is per key, across every process that uses it, and the library can't keep it. More than 68 encryptions
  per second, all the time, reach half in less than a year. Beyond the limit the risk that a random nonce repeats is no
  longer negligible, and a repeated nonce breaks the encryption
  ([NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), section 8.3).
- An old key that takes over again continues its count. If a key is over the limit and stays for decryption, make sure that
  nothing brings it back, a clock that goes back included.

## The key for identifiers

Changing it changes every identifier, so stored ones have to be computed again. Do it only if the key may have leaked.
While processes have different keys, lookups fail and duplicates appear.

## Why not the store's own versions

A store such as Secrets Manager keeps a current and a previous version of a secret, but both are versions of one document.
With them, a new key would be in use as soon as it was current, before every process had it, and an old one would be lost
after two rotations. Here the document says which keys are in use, and the store's versions only help to undo a bad edit.
