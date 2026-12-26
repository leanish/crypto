# Keys

How the keyset works, and how to rotate a key without losing data. Read it before the first rotation.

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

**The document is a secret:** whoever reads it can decrypt every token of its keys.

| Field | Rule |
| --- | --- |
| `version` | Always `1` |
| `encryption` | One or more keys. Encrypting uses the one with the latest `primaryFrom` that isn't in the future. Decrypting uses the key that the token names, whatever its `primaryFrom` |
| `ids` | Optional, with exactly one key, which `primary` names |
| Key id | 1 to 16 characters from `a-z` and `0-9`. It is public, so it must say nothing about the key. The two sections can't share one. It belongs to one key forever: never give it to another, even after removing the first |
| `material` | 32 random bytes in Base64URL without padding, made independently for each key. A document with the same material twice is refused |
| `primaryFrom` | A UTC date and time like `2026-12-01T00:00:00Z`: a four-digit year, seconds (`00` to `59`) and the final `Z` are required, and up to nine digits of a second are allowed. No two keys share an instant, however it is written |

Anything else in the document is refused, repeated or unknown fields included. `Keyset.generateJson()` writes a keyset with one key in each section.

## Rotating the encryption key

1. **Add a key** to the existing document. Take the encryption key of a new `Keyset.generateJson()`, **change its `primaryFrom`, which says now, to an instant in the future that is later than every other key's,** and check that its id was never used before. Leave `ids` as it is.
2. **Give every process the new document before that instant.** A `SecretCrypto` with a stored keyset reads it by itself. A `Crypto`, or a `SecretCrypto` whose property holds the keyset itself, has to be made again. From that instant, by its own clock, each process that has read the new document encrypts with the new key.
3. **If the old key has to go,** decrypt and encrypt again what is still under it. Its tokens start with `v1.<key id>.`, so a query finds them.
4. **Before removing it,** make sure that every process that writes has stopped using it, and that its writes under way have finished. The query can't tell you that: a process that couldn't read the new document still writes with the old key. Then repeat the query, and remove the key only when nothing that has to be readable needs it, backups included.

**How long to wait.** Before `primaryFrom`, leave more than `refreshInterval`, the store's latency and the clocks' differences together. A day is a good default. Check it where the document is published, because the library can't know when that was.

**A process that couldn't read the new document** keeps encrypting with the old key, which works while that key is there. If the store itself fails, it stops about an hour after its last read, unless you [change that](reference.md#with-secret-service). It fails to read tokens of the new key until it gets the document: the store has to return it, and `missRefreshInterval` has to allow asking for it.

**Removing a key isn't part of rotating.** Once a process uses a document without it, every token under it fails there with `UnknownKeyException`, in backups too, until the key is back.

## Going back

Move the newer key's `primaryFrom` into the future, or give the older key one that has already arrived and is later than any other that has. The rule is always the same: of all the keys, the latest `primaryFrom` that has arrived encrypts, and with none nothing can. Processes switch as they get the document.

- Restoring an older version of the document is safe only if it has every key that may have encrypted something.
- A postponed key takes over again when its new instant arrives. Don't just postpone a compromised key: encrypt again with another one what you still need, and then remove it.

## Limits

- **A key must never encrypt more than 2³² values.** That is per key material: every process and application that uses it counts, under any key id, and the library can't keep the count. Beyond the limit, the risk that a random nonce repeats is no longer negligible, and a repeated nonce breaks the encryption ([NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), section 8.3).
- **Replace it at least once a year, and well before the limit,** for example at half of it. More than 68 encryptions per second, all the time, reach half in less than a year.
- **An old key that takes over again continues its count.** If a key is over the limit and stays for decryption, make sure that nothing brings it back, a clock that goes back included.

## The key for identifiers

It doesn't rotate. Changing it changes every identifier, so stored ones have to be computed again, and while processes have different keys, lookups fail and duplicates appear. Do it only if the key may have leaked.

## Why not the store's own versions

A store such as Secrets Manager keeps a current and a previous version of a secret, but both are versions of one document. With them, a new key would be in use as soon as it was current, before every process had it, and after two rotations an old one would be neither the current version nor the previous one, so nothing would find it. Here the document says which keys are in use, and the store's versions only help to undo a bad edit.
