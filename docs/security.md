# Security

What the library protects, what it leaves to you, and what quantum computers change.

## What the library does

- **Encrypts with AES-256-GCM,** as the Java runtime implements it, with a random 96-bit nonce for each value and a 128-bit tag. The tag also covers the format version, the key id, the purpose, and whether the value was text or bytes.
- **Makes identifiers with HMAC-SHA-256,** with a key that is used for nothing else.
- **Checks the runtime's cryptography first.** With test keys, `Crypto.of` makes AES-GCM open a known answer and what it has just encrypted, and HMAC-SHA-256 and SHA-256 give known answers.
- **Keeps secrets out of its messages, logs and `toString`:** no keys, plaintexts or tokens. Exceptions of the store that secret-service reads from can reach the caller as they are, so a store must keep the keyset out of them. The library doesn't promise to erase anything from memory.

## What it leaves to you

- **Distributing the keys.** The library performs no key exchange: whoever can read the keyset, where it is stored or on its way, can decrypt every token of its keys.
- **Keeping within a key's [limit](keys.md#limits).**
- **Not repeating random numbers.** Two copies of a running process, or of a virtual machine restored twice from the same snapshot, can draw the same nonces. Restart the process after cloning or restoring one.
- **Expiry, replays and moved tokens.** A token decrypts for as long as its key exists, wherever it is copied, with the same purpose and content type.
- **Making each key independently.** A keyset with the same key twice is refused, but the library can't tell how keys were made.

The realistic risks are a leaked key, a key used beyond its limit, and mistakes in this code. No practical classical attack is known that recovers a randomly made AES-256 key from what it encrypted.

## Quantum computers

**Stored tokens: no practical attack is known.** The generic quantum search for one random 256-bit key, Grover's algorithm, takes on the order of 2¹²⁸ evaluations of the cipher. That is the cost of generic search, not a proof that no better attack on AES exists. Shor's algorithm, which threatens RSA and elliptic curves, has no known counterpart for AES.

**The keyset on the network: this is the weak point.** If someone records today a TLS connection that carries the keyset, and breaks its key exchange later, they get its keys, and can decrypt every token under them that they captured.

If the data has to stay secret for many years, use hybrid post-quantum TLS (such as X25519MLKEM768) on every connection that carries the keyset, to publish it and to read it. Check which group is actually negotiated: offering one doesn't mean that it's chosen. Where to look:

- the JDK: [JEP 527](https://openjdk.org/jeps/527) and your vendor's release notes;
- the AWS SDK for Java: [post-quantum TLS](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/post-quantum.html);
- the service that stores the keyset, for example [Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/data-protection.html).

## Other algorithms

A token never says which algorithm to use. Version 1 has one, and another one, or a combination of two, would be a new version of the format.
