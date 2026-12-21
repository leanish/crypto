# Security

## What the library does

- Values are encrypted with AES-256-GCM as the Java runtime implements it, with a random 96-bit nonce for each one and a
  128-bit tag. The tag also covers the format version, the key id, the purpose, and whether the value was text or bytes.
- Identifiers are HMAC-SHA-256 with a key that is used for nothing else.
- `Crypto.of` checks the runtime's cryptography against known answers, with test keys, before anything uses it.
- Keys, plaintexts and tokens never go into messages, logs or `toString`. The library doesn't promise to erase them from
  memory.

## What it leaves to you

- **Distributing the keys.** The library uses keys that both sides already have. It performs no key exchange: whoever can
  read the keyset, where it is stored or on its way, can decrypt everything.
- **Keeping within a key's limit.** See [Keys](keys.md#limits).
- **Not repeating random numbers.** Two copies of a running process, or of a virtual machine restored twice from the same
  snapshot, can draw the same nonces. Restart the process after cloning or restoring one.
- **Expiry, replays and moved tokens.** A token decrypts for as long as its key exists, wherever it is.

The realistic risks are a leaked key, a key used beyond its limit, and mistakes in this code. No practical attack is known
that recovers an AES-256 key from what it encrypted.

## Quantum computers

- **Stored tokens.** The best known general attack, Grover's algorithm, needs about 2¹²⁸ steps to find one random 256-bit key.
  Shor's algorithm, which threatens RSA and elliptic curves, has no known counterpart for AES. No practical quantum attack is
  known on stored tokens alone.
- **The keyset on the network.** This is the weak point. If someone records today a TLS connection that carries the keyset,
  and breaks its key exchange later, they get the keys and with them every token they captured.

If the data has to stay secret for many years, use hybrid post-quantum TLS (such as X25519MLKEM768) on every connection that
carries the keyset, to publish it and to read it, and check which group is actually negotiated: offering one doesn't mean
that it's chosen. Where to look:

- the JDK: [JEP 527](https://openjdk.org/jeps/527) and your vendor's release notes;
- the AWS SDK for Java: [post-quantum TLS](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/post-quantum.html);
- the service that stores the keyset, for example
  [Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/data-protection.html).

## Other algorithms

A token never says which algorithm to use. Version 1 has one, and another one, or a combination of two, would be a new
version of the format.
