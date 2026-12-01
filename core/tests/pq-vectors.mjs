// Writes tests/pq-vectors.json with @noble, an implementation independent of the core.
// Run from the repository root: node core/tests/pq-vectors.mjs
import { writeFileSync } from 'node:fs';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const seq = (start, length) => Uint8Array.from({ length }, (_, i) => (start + i) % 256);
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const ascii = (text) => new TextEncoder().encode(text);
const concat = (...parts) => Uint8Array.from(parts.flatMap((part) => [...part]));
const u32 = (n) => Uint8Array.from([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const frame = (...parts) => concat(...parts.flatMap((part) => [u32(part.length), part]));

const kem = [0x10, 0x55, 0xa0].map((start) => {
  const seed = seq(start, 64);
  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  const randomness = seq(start + 1, 32);
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, randomness);
  if (hex(ml_kem1024.decapsulate(cipherText, secretKey)) !== hex(sharedSecret)) throw new Error('decapsulation');
  return { seed: hex(seed), publicKey: hex(publicKey), randomness: hex(randomness), cipherText: hex(cipherText), sharedSecret: hex(sharedSecret) };
});

const dh = [0x21, 0x77].map((start) => {
  const a = seq(start, 32);
  const b = seq(start + 40, 32);
  return { secret: hex(a), publicKey: hex(x25519.getPublicKey(a)), peer: hex(x25519.getPublicKey(b)), shared: hex(x25519.getSharedSecret(a, x25519.getPublicKey(b))) };
});

const signatures = [['setup', 'first message'], ['device list entry', '']].map(([purpose, message], index) => {
  const edSeed = seq(0x30 + index, 32);
  const mlSeed = seq(0x60 + index, 32);
  const keys = ml_dsa87.keygen(mlSeed);
  const publicKey = concat(ed25519.getPublicKey(edSeed), keys.publicKey);
  const transcript = frame(ascii('EC-PQAI v1 signature'), Uint8Array.from([0, 1]), ascii(purpose), sha512(ascii(message)));
  const randomness = seq(0x90 + index, 32);
  const signature = concat(
    ed25519.sign(transcript, edSeed),
    ml_dsa87.sign(transcript, keys.secretKey, { context: ascii('EC-PQAI v1'), extraEntropy: randomness }),
  );
  const identityKeyId = sha512(frame(ascii('EC-PQAI v1 identity'), Uint8Array.from([0, 1]), publicKey.subarray(0, 32), publicKey.subarray(32))).subarray(0, 32);
  return {
    ed25519Seed: hex(edSeed), mlDsaSeed: hex(mlSeed), publicKey: hex(publicKey), identityKeyId: hex(identityKeyId),
    purpose, message: hex(ascii(message)), randomness: hex(randomness), transcript: hex(transcript), signature: hex(signature),
  };
});

writeFileSync(new URL('./pq-vectors.json', import.meta.url), JSON.stringify({ kem, dh, signatures }, null, 2) + '\n');
