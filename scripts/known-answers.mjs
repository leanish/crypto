// Writes the known answers the tests check the library against. It uses Node's crypto (OpenSSL) and nothing from the
// library, so a mistake in the library's layout can't end up in its own vectors. The keys are examples: never use them.
//
//   node scripts/known-answers.mjs > crypto-core/src/test/resources/known-answers.json
import { createCipheriv, createHash, createHmac } from 'node:crypto';

const bytes = (first, length) => Buffer.from(Array.from({ length }, (_, i) => (first + i) % 256));

function tuple(...elements) {
  return Buffer.concat(elements.flatMap((element) => {
    const utf8 = Buffer.from(element, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(utf8.length);
    return [length, utf8];
  }));
}

function token({ key, keyId, nonce, purpose, contentType, plaintext }) {
  const aad = tuple('crypto-token', 'v1', keyId, purpose, contentType);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const body = Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return {
    key: key.toString('base64url'),
    keyId,
    nonce: nonce.toString('hex'),
    purpose,
    contentType,
    plaintext: plaintext.toString('hex'),
    aad: aad.toString('hex'),
    token: `v1.${keyId}.${body.toString('base64url')}`,
  };
}

function id({ key, domain, parts }) {
  const input = tuple('crypto-id', domain, ...parts);
  return {
    key: key.toString('base64url'),
    domain,
    parts,
    input: input.toString('hex'),
    id: createHmac('sha256', key).update(input).digest('base64url'),
  };
}

const key = bytes(0x00, 32);
const idKey = bytes(0x80, 32);
const text = (value) => Buffer.from(value, 'utf8');

console.log(JSON.stringify({
  tokens: [
    { key, keyId: 'k2xq9mpa', nonce: bytes(0x40, 12), purpose: 'oauth-access-token', contentType: 'text', plaintext: text('an access token') },
    { key, keyId: 'k2xq9mpa', nonce: bytes(0x50, 12), purpose: 'oauth-access-token', contentType: 'bytes', plaintext: bytes(0xf0, 40) },
    { key, keyId: 'a', nonce: bytes(0x60, 12), purpose: 'a', contentType: 'text', plaintext: text('') },
    { key, keyId: '0123456789abcdef', nonce: bytes(0x70, 12), purpose: 'user.e-mail_v2', contentType: 'text', plaintext: text('käse 渡 🔑') },
  ].map(token),
  ids: [
    { key: idKey, domain: 'user', parts: ['someone@example.com'] },
    { key: idKey, domain: 'account', parts: ['someone@example.com'] },
    { key: idKey, domain: 'user', parts: ['12', '3'] },
    { key: idKey, domain: 'user', parts: ['1', '23'] },
    { key: idKey, domain: 'user', parts: ['ab'] },
    { key: idKey, domain: 'user', parts: ['a', 'b'] },
    { key: idKey, domain: 'user', parts: ['', 'käse 渡 🔑'] },
  ].map(id),
  // Every length around SHA-256's block and padding boundaries, and a long one.
  digests: [...Array(131).keys(), 100_000].map((length) => ({
    length,
    digest: createHash('sha256').update(bytes(7, length)).digest('hex'),
  })),
  textDigests: ['', 'abc', 'käse 渡 🔑'].map((value) => ({
    text: value,
    digest: createHash('sha256').update(text(value)).digest('base64url'),
  })),
}, null, 2));
