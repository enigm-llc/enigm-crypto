import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import test from 'node:test';
import {
  encryptEnigmAttachment, decryptEnigmAttachment,
  encryptEnigmAttachmentStream, decryptEnigmAttachmentStream,
} from '../src/index.ts';

const block = 256 * 1024;
const overhead = 28;
const random = (n: number) => new Uint8Array(randomBytes(n));
function reader(bytes: Uint8Array) {
  let offset = 0;
  return async (maximum: number) => {
    assert.ok(maximum <= block + overhead);
    if (offset === bytes.length) return null;
    const data = bytes.subarray(offset, offset + Math.min(maximum, 3077));
    offset += data.length;
    return data;
  };
}
function staging() {
  const chunks: Uint8Array[] = [];
  return {
    committed: false, aborted: false,
    async write(bytes: Uint8Array) {
      assert.ok(bytes.length <= block + overhead);
      chunks.push(bytes.slice());
    },
    async commit() { this.committed = true; },
    async abort() { this.aborted = true; chunks.length = 0; },
    result() { assert.ok(this.committed); return Buffer.concat(chunks); },
  };
}
async function seal(plain: Uint8Array) {
  const output = staging();
  const key = await encryptEnigmAttachmentStream(plain.length, reader(plain), output, random);
  return {key, wire: output.result()};
}

test('directional limits preserve legacy v2 reads and the shared fallback', () => {
  const plain = random(5);
  const limits = {maximumSendBytes: 4, maximumReceiveBytes: 5};
  const {fileKey, encrypted} = encryptEnigmAttachment(plain, random);
  assert.throws(() => encryptEnigmAttachment(plain, random, limits), /size limit/);
  assert.deepEqual(decryptEnigmAttachment(encrypted, fileKey, undefined, limits), plain);
  assert.throws(() => decryptEnigmAttachment(encrypted, fileKey, undefined, {maximumPlaintextBytes: 4}));
  assert.throws(() => encryptEnigmAttachment(plain, random, {maximumSendBytes: 0}));
});

test('stream round trips empty, exact and partial blocks through short reads', async () => {
  for (const n of [0, 1, block, block + 1, 8 * 1024 * 1024]) {
    const plain = random(n);
    const {key, wire} = await seal(plain);
    assert.equal(wire.length, 5 + n + overhead * Math.max(1, Math.ceil(n / block)));
    const target = staging();
    await decryptEnigmAttachmentStream(key, reader(wire), target);
    assert.deepEqual(target.result(), Buffer.from(plain));
  }
});

test('invalid, reordered, truncated or extended records never commit', async () => {
  const {key, wire} = await seal(random(2 * block));
  const first = 5 + block + overhead;
  const swapped = Buffer.concat([wire.subarray(0, 5), wire.subarray(first), wire.subarray(5, first)]);
  const altered = (i: number) => { const copy = Buffer.from(wire); copy[i] ^= 1; return copy; };
  for (const input of [swapped, altered(0), altered(4), altered(wire.length - 1),
    wire.subarray(0, -1), wire.subarray(0, first), Buffer.concat([wire, Buffer.of(0)])]) {
    const target = staging();
    await assert.rejects(decryptEnigmAttachmentStream(key, reader(input), target));
    assert.ok(target.aborted && !target.committed);
  }
});

test('stream limits precede payload reads and sink errors abort staging', async () => {
  const {key, wire} = await seal(random(6));
  const target = staging();
  const limits = {maximumSendBytes: 5, maximumReceiveBytes: 4};
  let reads = 0;
  const source = reader(wire);
  const read = async (max: number) => { reads++; return source(max); };
  await assert.rejects(encryptEnigmAttachmentStream(6, read, target, random, limits), /size limit/);
  assert.equal(reads, 0);
  await assert.rejects(decryptEnigmAttachmentStream(key, read, staging(), limits), /size limit/);
  assert.equal(reads, 1);
  await assert.rejects(encryptEnigmAttachmentStream(8388609, read, staging(), random), /size limit/);
  const output = staging();
  output.write = async () => { throw new Error('storage full'); };
  await assert.rejects(decryptEnigmAttachmentStream(key, reader(wire), output), /storage full/);
  assert.ok(output.aborted && !output.committed);
  await assert.rejects(encryptEnigmAttachmentStream(1, reader(random(2)), staging(), random), /Trailing/);
  await assert.rejects(encryptEnigmAttachmentStream(2, reader(random(1)), staging(), random), /truncated/);
});

test('binary record matches an independent AES-256-GCM vector', async () => {
  const target = staging();
  const key = await encryptEnigmAttachmentStream(3, reader(Buffer.from('abc')), target,
    n => new Uint8Array(n).fill(n === 32 ? 1 : 2));
  assert.equal(key, Buffer.alloc(32, 1).toString('base64'));
  assert.equal(target.result().toString('hex'),
    '030000000302020202020202020202020266b4aa4673501799d5aaa162c76ef3eb4b61e0');
});

test('native v2 checks expanded size before requesting a key or invoking the codec', async () => {
  const {jsEngine, setEngineForTesting} = await import('../src/core/engine.ts');
  setEngineForTesting({...jsEngine, backend: 'native'});
  const bytes = 48 * 1024 * 1024;
  const stop = () => { throw new Error('key requested'); };
  const limits = {maximumSendBytes: 50 * 1024 * 1024};
  try {
    const data = new Uint8Array(bytes + 1);
    assert.throws(() => encryptEnigmAttachment(data, stop, limits), /size limit/);
    assert.throws(() => encryptEnigmAttachment(data.subarray(0, bytes), stop, limits), /key requested/);
  } finally {
    setEngineForTesting(undefined);
  }
});
