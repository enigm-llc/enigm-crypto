import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn, spawnSync, type ChildProcessWithoutNullStreams} from 'node:child_process';
import {createHash, createPrivateKey, createPublicKey, sign as signEd25519} from 'node:crypto';
import {existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {ED25519_TORSION_SUBGROUP, ed25519} from '@noble/curves/ed25519.js';
import {bytesToNumberLE} from '@noble/curves/utils.js';
import {sha512} from '@noble/hashes/sha2.js';
import {
  EcPqaiError, MessagingDriver, ServiceClient, Envelopes, LogOperator, MessagingClient, PolicyAuthority, SERVICE_PROOF_PURPOSE, Verifier, frame, unframe, wasmBridge, type AccountProof, type Bridge, type Bytes,
  type Created, type Peer, type Published, type Sent,
} from '../src/messaging/index.ts';
import {chunks, number, toFlag, toNumber, utf8} from '../src/messaging/wire.ts';
import {rootSetId} from '../src/messaging/root-set.ts';

// The core, run as a separate process. Build it with
//   cargo build --release --example bridge --manifest-path core/Cargo.toml
const BINARY = join(import.meta.dirname, '..', 'core', 'target', 'release', 'examples', 'bridge');
const skip = existsSync(BINARY) ? false : 'the core bridge is not built';

const NOW = 1_800_000_000_000;
const DAY = 24 * 60 * 60 * 1000;
const CONVERSATION = new Uint8Array(16).fill(0xc0);

class ProcessBridge implements Bridge {
  private readonly child: ChildProcessWithoutNullStreams;
  private buffered = Buffer.alloc(0);
  private readonly waiting: {resolve: (value: Bytes) => void; reject: (error: Error) => void}[] = [];

  constructor() {
    this.child = spawn(BINARY, {stdio: ['pipe', 'pipe', 'pipe']});
    this.child.stdout.on('data', (data: Buffer) => {
      this.buffered = Buffer.concat([this.buffered, data]);
      while (this.buffered.length >= 5) {
        const length = this.buffered.readUInt32BE(1);
        if (this.buffered.length < 5 + length) return;
        const status = this.buffered[0]!;
        const result = new Uint8Array(this.buffered.subarray(5, 5 + length));
        this.buffered = this.buffered.subarray(5 + length);
        const next = this.waiting.shift()!;
        if (status === 0) next.resolve(result);
        else next.reject(EcPqaiError.fromCode(status));
      }
    });
  }

  call(operation: number, input: Bytes): Promise<Bytes> {
    return new Promise((resolve, reject) => {
      this.waiting.push({resolve, reject});
      const head = Buffer.alloc(6);
      head.writeUInt16BE(operation, 0);
      head.writeUInt32BE(input.length, 2);
      this.child.stdin.write(Buffer.concat([head, input]));
    });
  }

  close(): void {
    this.child.stdin.end();
  }
}

/** What a deployment provides: root keys with a policy, and the transparency log. */
class Service {
  readonly bridge = new ProcessBridge();
  roots: Bytes[] = [];
  policy: Bytes = new Uint8Array();

  async start(): Promise<void> {
    const parts = unframe(await this.bridge.call(60001, frame([number(NOW)])));
    this.roots = unframe(parts[0]!);
    this.policy = parts[1]!;
  }

  async record(entries: readonly Published[]): Promise<void> {
    await this.bridge.call(60002, frame([frame(entries.map(entry => frame([entry.encoded, entry.signature])))]));
  }

  async note(now: number): Promise<{note: Bytes; size: number}> {
    const parts = unframe(await this.bridge.call(60003, frame([number(now)])));
    return {note: parts[0]!, size: toNumber(parts[1]!)};
  }

  async consistency(from: number): Promise<Bytes[]> {
    return chunks(unframe(await this.bridge.call(60004, frame([number(from)])))[0]!, 32);
  }

  async proof(accountId: Bytes): Promise<AccountProof> {
    const fields = unframe(unframe(await this.bridge.call(60005, frame([accountId])))[0]!);
    const ancestors = unframe(fields[6]!).map(item => {
      const parts = unframe(item);
      return {key: parts[0]!, value: parts[1]!, sibling: parts[2]!, right: toFlag(parts[3]!)};
    });
    return {lastEvent: fields[0]!, mapRoot: fields[1]!, inclusion: chunks(fields[2]!, 32), value: fields[3]!, left: fields[4]!, right: fields[5]!, ancestors};
  }
}

interface User {
  bridge: ProcessBridge;
  client: MessagingClient;
  accountId: Bytes;
  peer: Peer;
  entries: Published[];
  setupKey: Published;
  receiveKey: Published;
  checkpointSize: number;
}

function options(directory: string, tag: number, knownGeneration = 0) {
  return {
    path: join(directory, `${tag}.db`),
    storageKey: new Uint8Array(32).fill(7),
    knownGeneration,
    deviceSecret: new Uint8Array(32).fill(tag),
    accountId: new Uint8Array(16).fill(tag),
  };
}

async function sync(user: User, service: Service, now = NOW): Promise<void> {
  const {note, size} = await service.note(now);
  await user.client.useCheckpoint(note, await service.consistency(user.checkpointSize), now);
  user.checkpointSize = size;
}

async function createUser(directory: string, tag: number, service: Service): Promise<User> {
  const bridge = new ProcessBridge();
  const {client, created}: {client: MessagingClient; created: Created} = await MessagingClient.create(bridge, options(directory, tag), NOW);
  const accountId = new Uint8Array(16).fill(tag);
  const user: User = {bridge, client, accountId, peer: {accountId, deviceId: created.deviceId}, entries: [created.entry], setupKey: created.setupKey, receiveKey: created.receiveKey, checkpointSize: 0};
  await service.record(user.entries);
  await client.usePolicy(service.policy, service.roots, NOW);
  await sync(user, service);
  return user;
}

async function learn(user: User, other: User, service: Service): Promise<void> {
  await user.client.acceptList(other.accountId, other.entries, await service.proof(other.accountId));
  await user.client.acceptKeys(other.peer, {setupKey: other.setupKey, receiveKey: other.receiveKey}, NOW);
}

function deliveryOf(sent: Sent, from: User, to: User, knownAccount = true) {
  const packet = sent.packets.find(item => Buffer.compare(item.to.deviceId, to.peer.deviceId) === 0);
  assert.ok(packet, 'a packet for the device');
  return {from: from.peer, conversationId: CONVERSATION, messageId: sent.messageId, contentHash: sent.contentHash, packet: packet.packet, knownAccount};
}

const text = (body: string) => ({contentType: 1, sentAt: NOW, body: utf8(body)});

async function world(name: string): Promise<{directory: string; service: Service; alice: User; bob: User; close: () => void}> {
  const directory = mkdtempSync(join(tmpdir(), `ecpqai-ts-${name}-`));
  const service = new Service();
  await service.start();
  const alice = await createUser(directory, 1, service);
  const bob = await createUser(directory, 2, service);
  await sync(alice, service);
  await sync(bob, service);
  await learn(alice, bob, service);
  await learn(bob, alice, service);
  const close = () => {
    for (const bridge of [service.bridge, alice.bridge, bob.bridge]) bridge.close();
    rmSync(directory, {recursive: true, force: true});
  };
  return {directory, service, alice, bob, close};
}

test('two accounts exchange messages through the core', {skip}, async () => {
  const {alice, bob, close} = await world('exchange');
  try {
    const accounts = [bob.accountId, alice.accountId];
    assert.deepEqual(await alice.client.recipients(accounts), [bob.peer]);
    await alice.client.prepareSession(bob.peer, NOW);

    const sent = await alice.client.send(CONVERSATION, accounts, text('hello bob'), NOW);
    assert.equal(sent.packets.length, 1);
    assert.equal(sent.missing.length, 0);
    assert.equal(sent.capsule?.length, 64);
    assert.equal(sent.generation, (await alice.client.state()).generation);

    const received = await bob.client.receive(deliveryOf(sent, alice, bob), NOW);
    assert.equal(received.new, true);
    assert.equal(received.retention, 0);
    assert.deepEqual(received.actions, []);
    const content = await bob.client.read(sent.object, CONVERSATION, sent.messageId, alice.peer);
    assert.equal(Buffer.from(content.body).toString(), 'hello bob');
    assert.equal(content.sentAt, NOW);

    // The two users verify each other: one scans, the other compares the digits.
    const shown = await bob.client.verification(alice.accountId);
    assert.match(shown.digits, /^\d{60}$/);
    assert.equal(shown.keysSince, NOW);
    assert.equal((await alice.client.verification(bob.accountId)).digits, shown.digits);
    assert.equal(await alice.client.isVerified(bob.accountId), false);
    assert.deepEqual((await alice.client.verifyScanned(shown.code)).accountId, bob.accountId);
    assert.equal(await alice.client.isVerified(bob.accountId), true);
    await assert.rejects(bob.client.verifyScanned(shown.code), {status: 'input'});
    assert.deepEqual((await bob.client.setVerified(alice.accountId, true)).packets, []);
    assert.equal(await bob.client.isVerified(alice.accountId), true);
    const marks = await bob.client.exportVerified();
    assert.equal(marks.length, 4 + 16 + 4 + 64 + 1);
    await bob.client.setVerified(alice.accountId, false);
    assert.equal(await bob.client.isVerified(alice.accountId), false);
    await bob.client.importVerified(marks);
    assert.equal(await bob.client.isVerified(alice.accountId), true);

    // Delivered again, it is acknowledged with the same capsule and not processed twice.
    const again = await bob.client.receive(deliveryOf(sent, alice, bob), NOW);
    assert.equal(again.new, false);
    assert.deepEqual(again.capsule, received.capsule);

    // From history, each account with its own capsule.
    await bob.client.forget(CONVERSATION, sent.messageId, alice.peer);
    const fromHistory = await bob.client.readHistory(sent.object, received.capsule!, CONVERSATION, sent.messageId, alice.peer);
    assert.equal(Buffer.from(fromHistory.body).toString(), 'hello bob');
    await assert.rejects(bob.client.readHistory(sent.object, sent.capsule!, CONVERSATION, sent.messageId, alice.peer), {status: 'rejected'});

    // Once the service has accepted the first packet, the next one is the small one.
    await alice.client.accepted(bob.peer, 0);
    const second = await alice.client.send(CONVERSATION, accounts, text('again'), NOW);
    assert.equal(second.packets[0]!.packet.length, 79);
    await bob.client.receive(deliveryOf(second, alice, bob), NOW);

    // A message that is not kept has no capsule.
    const once = await alice.client.send(CONVERSATION, accounts, text('view once'), NOW, false);
    assert.equal(once.capsule, undefined);
    assert.equal((await bob.client.receive(deliveryOf(once, alice, bob), NOW)).capsule, undefined);

    // An object that is not the one the packet named does not open.
    const altered = Uint8Array.from(second.object);
    altered[altered.length - 1]! ^= 1;
    await assert.rejects(bob.client.read(altered, CONVERSATION, second.messageId, alice.peer), {status: 'rejected'});
  } finally {
    close();
  }
});

test('a device the log has not confirmed gets nothing', {skip}, async () => {
  const directory = mkdtempSync(join(tmpdir(), 'ecpqai-ts-unconfirmed-'));
  const service = new Service();
  await service.start();
  const alice = await createUser(directory, 1, service);
  const bob = await createUser(directory, 2, service);
  try {
    await sync(alice, service);
    await assert.rejects(alice.client.send(CONVERSATION, [bob.accountId], text('x'), NOW), {status: 'state'});
    await alice.client.acceptList(bob.accountId, bob.entries);
    assert.deepEqual(await alice.client.recipients([bob.accountId]), []);
    const change = await alice.client.acceptList(bob.accountId, [], await service.proof(bob.accountId));
    assert.equal(change.newEra, false);
    assert.deepEqual(await alice.client.recipients([bob.accountId]), [bob.peer]);

    const verified = await alice.client.verifyDeviceList(bob.entries);
    assert.equal(verified.devices.length, 1);
    assert.deepEqual(verified.devices[0]!.deviceId, bob.peer.deviceId);
    const code = await alice.client.verificationCode(verified.genesis, (await alice.client.verifyDeviceList(alice.entries)).genesis);
    assert.match(code, /^\d{60}$/);
  } finally {
    for (const bridge of [service.bridge, alice.bridge, bob.bridge]) bridge.close();
    rmSync(directory, {recursive: true, force: true});
  }
});

test('keys are renewed, a session steps, and a restored store is recovered', {skip}, async () => {
  const {directory, alice, bob, close} = await world('lifecycle');
  try {
    const accounts = [bob.accountId];
    await alice.client.prepareSession(bob.peer, NOW);
    const first = await alice.client.send(CONVERSATION, accounts, text('1'), NOW);
    await bob.client.receive(deliveryOf(first, alice, bob), NOW);
    await alice.client.accepted(bob.peer, 0);

    const later = NOW + 8 * DAY;
    const due = await bob.client.maintenance(later, true);
    assert.ok(due.receiveKey);
    assert.equal(due.setupKey, undefined);
    assert.equal(due.rotateHistory, true);
    await alice.client.acceptKeys(bob.peer, {receiveKey: due.receiveKey}, later);
    const second = await alice.client.send(CONVERSATION, accounts, text('2'), later);
    assert.equal(second.packets[0]!.packet.length, 79 + 1637 + 56);
    await bob.client.receive(deliveryOf(second, alice, bob), later);

    // The store is closed, an older copy comes back, and the application knows a later
    // generation than the copy holds.
    const known = second.generation;
    await alice.client.lock();
    const {client: restored, opened} = await MessagingClient.open(alice.bridge, options(directory, 1, known + 5), alice.peer.deviceId);
    assert.equal(opened.restored, true);
    await assert.rejects(restored.send(CONVERSATION, accounts, text('3'), later), {status: 'state'});
    assert.deepEqual(await restored.recoverFromRestore(), [bob.peer]);
    await restored.prepareSession(bob.peer, later);
    const third = await restored.send(CONVERSATION, accounts, text('3'), later);
    await bob.client.receive(deliveryOf(third, alice, bob), later);
    assert.equal(Buffer.from((await bob.client.read(third.object, CONVERSATION, third.messageId, alice.peer)).body).toString(), '3');
  } finally {
    close();
  }
});

test('a second device is linked with a code and six digits', {skip}, async () => {
  const directory = mkdtempSync(join(tmpdir(), 'ecpqai-ts-linking-'));
  const service = new Service();
  await service.start();
  const phone = await createUser(directory, 2, service);
  const tabletBridge = new ProcessBridge();
  try {
    const {client: device, joined: pending} = await MessagingClient.join(tabletBridge, {...options(directory, 10), accountId: phone.accountId}, NOW);
    await device.usePolicy(service.policy, service.roots, NOW);
    const tabletPeer = {accountId: phone.accountId, deviceId: pending.deviceId};

    const code = await device.linkCode(NOW);
    const offer = await phone.client.linkOffer(code, pending.identityPublicKey, pending.setupKey, NOW);
    assert.deepEqual(offer.to, tabletPeer);
    const accepted = await device.linkAccept(phone.peer, offer.packet, phone.entries, phone.setupKey, NOW);
    const digits = await phone.client.linkDigits(tabletPeer, accepted.packet, code, pending.identityPublicKey, offer.transcript, NOW);
    assert.equal(digits, accepted.digits);
    assert.ok(digits >= 0 && digits < 1_000_000);

    const finished = await phone.client.linkFinish(tabletPeer, pending.identityPublicKey, NOW);
    assert.equal(finished.packets.length, 1);
    const received = await device.receiveDetached(phone.peer, finished.packets[0]!, NOW);
    assert.equal(received.notice.kind, 'history-key');
    const change = await device.acceptList(phone.accountId, [finished.entry]);
    assert.deepEqual(change.added, [pending.deviceId]);
    assert.equal((await phone.client.verifyDeviceList([...phone.entries, finished.entry])).devices.length, 2);
    // The code is used up.
    await assert.rejects(device.linkAccept(phone.peer, offer.packet, phone.entries, phone.setupKey, NOW), {status: 'state'});
  } finally {
    for (const bridge of [service.bridge, phone.bridge, tabletBridge]) bridge.close();
    rmSync(directory, {recursive: true, force: true});
  }
});

test('attachments are encrypted in chunks and checked against their hash', {skip}, async () => {
  const bridge = new ProcessBridge();
  try {
    const client = new MessagingClient(bridge);
    const data = Uint8Array.from({length: 150_000}, (_, index) => index % 251);
    const fileKey = new Uint8Array(32).fill(3);
    const file = await client.encryptFile(data, new Uint8Array(16).fill(1), new Uint8Array(32).fill(2), fileKey);
    assert.equal(file.chunks.length, 3);
    assert.deepEqual(await client.decryptFile(fileKey, file), data);
    const swapped = {...file, chunks: [file.chunks[1]!, file.chunks[0]!, file.chunks[2]!]};
    await assert.rejects(client.decryptFile(fileKey, swapped), {status: 'rejected'});
    await assert.rejects(client.decryptFile(new Uint8Array(32).fill(4), file), {status: 'rejected'});
  } finally {
    bridge.close();
  }
});

test('the native bridge maps results and statuses, and refuses to work without the core', async () => {
  const {nativeBridge} = await import('../src/messaging/native.ts');
  const host = globalThis as Record<string, unknown>;
  assert.throws(() => nativeBridge(), {status: 'failed'});

  const calls: number[] = [];
  let closed = 0;
  host.__ecpqai = {
    abiVersion: 1,
    open: () => 7,
    close: (session: number) => { closed = session; },
    call(session: number, operation: number, input: Bytes, resolve: (result: ArrayBuffer) => void, reject: (status: number) => void) {
      calls.push(session, operation);
      if (operation === 1) resolve(Uint8Array.from(input).reverse().buffer);
      else reject(operation);
    },
  };
  try {
    const bridge = nativeBridge();
    assert.deepEqual(await bridge.call(1, Uint8Array.of(1, 2, 3)), Uint8Array.of(3, 2, 1));
    await assert.rejects(bridge.call(4, new Uint8Array()), {status: 'waiting'});
    await assert.rejects(bridge.call(7, new Uint8Array()), {status: 'unsupported'});
    await assert.rejects(bridge.call(-1, new Uint8Array()), {status: 'failed'});
    assert.deepEqual(calls, [7, 1, 7, 4, 7, 7, 7, -1]);
    bridge.close();
    assert.equal(closed, 7);
    await assert.rejects(bridge.call(1, new Uint8Array()), {status: 'state'});
  } finally {
    delete host.__ecpqai;
  }
});

test('a request is cleared once the core has answered', async () => {
  const requests: Bytes[] = [];
  let answer = (): Promise<Bytes> => Promise.resolve(frame([new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)]));
  const bridge: Bridge = {
    call(_operation: number, input: Bytes) {
      assert(input.includes(7));
      requests.push(input);
      return answer();
    },
  };
  const secret = new Uint8Array(160).fill(7);
  const cleared = () => requests.length > 0 && requests.splice(0).every(request => request.length > 160 && !request.includes(7));
  // Each of the classes that call the core, with a key among the fields.
  await new Envelopes(bridge).sign(secret, 'purpose', utf8('message'), new Uint8Array(32));
  assert(cleared());
  await new LogOperator(bridge).signCheckpoint(secret, 'keys.example/v1', 1, new Uint8Array(32), new Uint8Array(32));
  assert(cleared());
  await new PolicyAuthority(bridge).rootPublicKey(secret);
  assert(cleared());
  await new MessagingClient(bridge).decryptFile(secret, {header: new Uint8Array(1), commitment: new Uint8Array(1), chunks: [], chunkList: new Uint8Array(1), fileHash: new Uint8Array(1)});
  assert(cleared());
  // Also when the core refuses, or the bridge fails before asking it.
  answer = () => Promise.reject(new EcPqaiError('rejected'));
  await assert.rejects(new PolicyAuthority(bridge).rootPublicKey(secret), {status: 'rejected'});
  assert(cleared());
  answer = () => { throw new EcPqaiError('failed'); };
  await assert.rejects(new PolicyAuthority(bridge).rootPublicKey(secret), {status: 'failed'});
  assert(cleared());
  // The key itself belongs to the caller.
  assert(secret.every(byte => byte === 7));

  // A bridge may hand the request over to a worker.
  const worker: Bridge = {call: (_operation, input) => Promise.resolve(structuredClone(input, {transfer: [input.buffer]}))};
  await new PolicyAuthority(worker).rootPublicKey(secret);
});

// The part that needs no device, as WebAssembly. Build it with
//   CC_wasm32_unknown_unknown=clang cargo build --release --no-default-features --features frodo --lib \
//     --target wasm32-unknown-unknown --manifest-path core/Cargo.toml
const WASM = join(import.meta.dirname, '..', 'core', 'target', 'wasm32-unknown-unknown', 'release', 'ecpqai_core.wasm');
const skipWasm = existsSync(WASM) && existsSync(BINARY) ? false : 'the WebAssembly core is not built';

test('the WebAssembly core verifies what the native core produced', {skip: skipWasm}, async () => {
  const directory = mkdtempSync(join(tmpdir(), 'ecpqai-ts-wasm-'));
  const service = new Service();
  await service.start();
  const alice = await createUser(directory, 1, service);
  try {
    const verifier = new Verifier(await wasmBridge(readFileSync(WASM)));
    const identity = (await alice.client.state()).identityPublicKey;

    // Signatures made by the device.
    assert.equal(await verifier.verifySignature(identity, 'setup key', alice.setupKey.encoded, alice.setupKey.signature), true);
    assert.equal(await verifier.verifySignature(identity, 'receive key', alice.setupKey.encoded, alice.setupKey.signature), false);
    assert.deepEqual(await verifier.identityKeyId(identity), await alice.client.identityKeyId(identity));

    // The device list, the same from both cores.
    const list = await verifier.verifyDeviceList(alice.entries);
    assert.deepEqual(list, await alice.client.verifyDeviceList(alice.entries));
    assert.deepEqual(list.devices[0]!.identityPublicKey, identity);
    const forged = [{encoded: alice.entries[0]!.encoded, signature: alice.setupKey.signature}];
    await assert.rejects(verifier.verifyDeviceList(forged), {status: 'rejected'});

    // The policy, with its three kinds of root signature, and a checkpoint with a quorum.
    const policy = await verifier.acceptPolicy(service.policy, service.roots, 0, NOW);
    assert.equal(policy.serial, 1);
    await assert.rejects(verifier.acceptPolicy(service.policy, service.roots, 2, NOW), {status: 'rejected'});
    await assert.rejects(verifier.acceptPolicy(service.policy, [...service.roots].reverse(), 0, NOW), {status: 'rejected'});
    const {note, size} = await service.note(NOW);
    const checkpoint = await verifier.verifyCheckpoint(note, policy.encoded, NOW);
    assert.equal(checkpoint.size, size);
    assert.equal(checkpoint.origin, 'keys.example/v1');
    await assert.rejects(verifier.verifyCheckpoint(note, policy.encoded, NOW + 2 * DAY), {status: 'rejected'});

    // Anything that needs a device is refused.
    const client = new MessagingClient(await wasmBridge(readFileSync(WASM)));
    await assert.rejects(client.state(), {status: 'input'});
  } finally {
    for (const bridge of [service.bridge, alice.bridge]) bridge.close();
    rmSync(directory, {recursive: true, force: true});
  }
});

test('the WebAssembly core exports its own interface only', {skip: skipWasm}, async () => {
  const exported = WebAssembly.Module.exports(await WebAssembly.compile(readFileSync(WASM))).map(item => item.name);
  // The FrodoKEM code calls the core by name for its randomness and for AES.
  assert.deepEqual(exported.filter(name => !name.startsWith('ecpqai_frodo_')).sort(), ['ecpqai_alloc', 'ecpqai_free', 'ecpqai_verify', 'memory']);
});

test('one-shot envelopes work in WebAssembly and between the two cores', {skip: skipWasm}, async () => {
  const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
  const context = utf8('enigm profile key grant v1');
  const nativeBridge = new ProcessBridge();
  try {
    const browser = new Envelopes(await wasmBridge(readFileSync(WASM)));
    const native = new Envelopes(nativeBridge);
    const owner = (tag: number) => ({accountId: new Uint8Array(16).fill(tag), deviceId: new Uint8Array(16).fill(tag), serial: 1, notBefore: NOW - DAY, notAfter: NOW + DAY});

    // Alice is in a browser, Bob on the native core.
    const aliceSeeds = random(64);
    const aliceIdentity = await browser.identityPublicKey(aliceSeeds);
    const bobSeeds = random(64);
    const bobIdentity = await native.identityPublicKey(bobSeeds);
    const bobPrivate = random(208);
    const bobKey = await native.createKey(bobSeeds, bobPrivate, owner(2), random(32));
    assert.equal(await browser.verifySignature(bobIdentity, 'setup key', bobKey.encoded, bobKey.signature), true);

    const envelope = await browser.seal(aliceSeeds, bobIdentity, bobKey, context, utf8('a profile key'), NOW, random(204));
    const held = {encoded: bobKey.encoded, privateKey: bobPrivate};
    const claimed = await native.sender(bobIdentity, held, context, envelope, NOW);
    assert.deepEqual(claimed.identityKeyId, await native.identityKeyId(aliceIdentity));
    const opened = await native.open(bobIdentity, held, context, envelope, NOW, aliceIdentity);
    assert.equal(Buffer.from(opened.payload).toString(), 'a profile key');
    assert.deepEqual(opened.transcript, claimed.transcript);

    // The other direction: sealed natively, opened in the browser.
    const alicePrivate = random(208);
    const aliceKey = await browser.createKey(aliceSeeds, alicePrivate, owner(1), random(32));
    const back = await native.seal(bobSeeds, aliceIdentity, aliceKey, context, utf8('thanks'), NOW, random(204));
    const read = await browser.open(aliceIdentity, {encoded: aliceKey.encoded, privateKey: alicePrivate}, context, back, NOW, bobIdentity);
    assert.equal(Buffer.from(read.payload).toString(), 'thanks');

    // Another sender, another context, a key not signed by the expected identity.
    await assert.rejects(native.open(bobIdentity, held, context, envelope, NOW, bobIdentity), {status: 'rejected'});
    await assert.rejects(native.open(bobIdentity, held, utf8('other'), envelope, NOW, aliceIdentity), {status: 'rejected'});
    await assert.rejects(browser.seal(aliceSeeds, aliceIdentity, bobKey, context, utf8('x'), NOW, random(204)), {status: 'rejected'});
    // A signature made in the browser verifies natively.
    const signature = await browser.sign(aliceSeeds, 'profile', utf8('statement'), random(32));
    assert.equal(await native.verifySignature(aliceIdentity, 'profile', utf8('statement'), signature), true);
    assert.equal(await native.verifySignature(aliceIdentity, 'other', utf8('statement'), signature), false);
  } finally {
    nativeBridge.close();
  }
});

test('both cores verify Ed25519 with the rule of section 3.1', {skip: skipWasm}, async () => {
  const nativeBridge = new ProcessBridge();
  try {
    const cores = [new Envelopes(await wasmBridge(readFileSync(WASM))), new Envelopes(nativeBridge)];
    const seeds = new Uint8Array(64).fill(3);
    const message = utf8('message');
    const identity = await cores[0]!.identityPublicKey(seeds);
    const signature = await cores[0]!.sign(seeds, 'purpose', message, new Uint8Array(32));
    const signed = frame([utf8('EC-PQAI v1 signature'), Uint8Array.of(0, 1), utf8('purpose'), sha512(message)]);
    const {scalar, pointBytes} = ed25519.utils.getExtendedPublicKey(seeds.subarray(0, 32));
    const {Fn, BASE} = ed25519.Point;

    // The holder of the key signs with R = nonce·B + torsion. The cofactored equation holds for
    // all of these; section 3.1 accepts only the ordinary one, without torsion or a small R.
    for (const nonce of [5n, 0n]) {
      for (const encoded of ED25519_TORSION_SUBGROUP) {
        const torsion = ed25519.Point.fromHex(encoded);
        const r = BASE.multiplyUnsafe(nonce).add(torsion).toBytes();
        const k = Fn.create(bytesToNumberLE(sha512(Buffer.concat([r, pointBytes, signed]))));
        const changed = new Uint8Array(Buffer.concat([r, Fn.toBytes(Fn.create(nonce + k * scalar)), signature.subarray(64)]));
        const ordinary = nonce !== 0n && torsion.is0();
        for (const core of cores) assert.equal(await core.verifySignature(identity, 'purpose', message, changed), ordinary);
      }
    }
  } finally {
    nativeBridge.close();
  }
});

test('the memory of the WebAssembly core after operations with test keys', {skip: skipWasm}, async t => {
  // The instance that wasmBridge makes, to read its memory.
  const instantiate = WebAssembly.instantiate;
  let core: {memory: WebAssembly.Memory; ecpqai_alloc(length: number): number; ecpqai_free(pointer: number, length: number): void} | undefined;
  t.mock.method(WebAssembly, 'instantiate', async (module: WebAssembly.Module, imports: WebAssembly.Imports) => {
    const instance = await instantiate(module, imports);
    core = instance.exports as unknown as typeof core;
    return instance;
  });
  const bridge = await wasmBridge(readFileSync(WASM));
  const {memory, ecpqai_alloc: allocate, ecpqai_free: free} = core!;
  // The stack is the first megabyte. A call keeps its own arguments at the end of it, and the
  // function that erases the rest leaves an address where it stops.
  const stackIsErased = () => new Uint8Array(memory.buffer, 0, (1 << 20) - 256).filter(byte => byte !== 0).length <= 4;
  const holds = (secret: Bytes) => {
    for (let at = 0; at + 8 <= secret.length; at += 4) {
      if (Buffer.from(memory.buffer).includes(secret.subarray(at, at + 8))) return true;
    }
    return false;
  };

  const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
  const [seeds, privateKey, sealing, payload, root] = [random(64), random(208), random(204), random(32), random(160)];
  const secrets = [seeds, privateKey, sealing, payload, root];
  const [keys, authority] = [new Envelopes(bridge), new PolicyAuthority(bridge)];
  const identity = await keys.identityPublicKey(seeds);
  assert(stackIsErased());
  const signature = await keys.sign(seeds, 'purpose', utf8('message'), random(32));
  assert(stackIsErased());
  const key = await keys.createKey(seeds, privateKey, {accountId: random(16), deviceId: random(16), serial: 1, notBefore: NOW - DAY, notAfter: NOW + DAY}, random(32));
  const envelope = await keys.seal(seeds, identity, key, utf8('context'), payload, NOW, sealing);
  assert(stackIsErased());
  const opened = await keys.open(identity, {encoded: key.encoded, privateKey}, utf8('context'), envelope, NOW, identity);
  assert.deepEqual(opened.payload, payload);
  assert(stackIsErased());
  await authority.rootPublicKey(root);
  assert(stackIsErased());
  assert(!secrets.some(holds));

  // Both checks find something when there is something to find.
  const pointer = allocate(seeds.length);
  new Uint8Array(memory.buffer, pointer, seeds.length).set(seeds);
  assert(holds(seeds));
  free(pointer, seeds.length);
  assert(!holds(seeds));
  assert(await keys.verifySignature(identity, 'purpose', utf8('message'), signature));
  assert(!stackIsErased());
});

test('a service built only with the library is accepted by clients', {skip: skipWasm}, async () => {
  // Everything the service does here runs in the WebAssembly core, as it would in Node:
  // root keys and policy, the log, checkpoints, the answers of a witness.
  const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
  const wasm = await wasmBridge(readFileSync(WASM));
  const [authority, operator, keys] = [new PolicyAuthority(wasm), new LogOperator(wasm), new Envelopes(wasm)];
  const origin = 'keys.example/v2';

  // Five root keys; three of their holders sign.
  const rootSeeds = [random(160), random(160), random(160), random(160), random(160)];
  const roots = await Promise.all(rootSeeds.map(seeds => authority.rootPublicKey(seeds)));
  const logSeeds = random(64);
  const logPublicKey = await keys.identityPublicKey(logSeeds);

  // A witness, played with Node's own Ed25519: cosignature/v1 over the checkpoint text.
  const witnessName = 'w.example/one';
  const witnessPrivate = createPrivateKey({key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), random(32)]), format: 'der', type: 'pkcs8'});
  const witnessKey = new Uint8Array(createPublicKey(witnessPrivate).export({format: 'der', type: 'spki'}).subarray(12));
  const cosign = (text: string, seconds: number) => {
    const id = createHash('sha256').update(witnessName).update('\n').update(Uint8Array.of(4)).update(witnessKey).digest().subarray(0, 4);
    const time = Buffer.alloc(8);
    time.writeBigUInt64BE(BigInt(seconds));
    const signature = signEd25519(null, Buffer.from(`cosignature/v1\ntime ${seconds}\n${text}`), witnessPrivate);
    return `\u2014 ${witnessName} ${Buffer.concat([id, time, signature]).toString('base64')}\n`;
  };

  const policy = await authority.encode({
    serial: 1, issued: NOW - DAY, expires: NOW + 60 * DAY, writeSuites: [1], readSuites: [1], minProtocolVersion: 1, deepStepDays: 0,
    logKeys: [{origin, key: logPublicKey, notBefore: NOW - DAY, notAfter: NOW + 60 * DAY}],
    witnesses: [{name: witnessName, operator: 1, type: 4, key: witnessKey}],
    quorum: 1, quorumPostQuantum: 0, quorumBoth: 0,
  });
  const signed = await authority.assemble(policy, [
    {root: 0, signature: await authority.sign(rootSeeds[0]!, policy, random(32))},
    {root: 2, signature: await authority.sign(rootSeeds[2]!, policy, random(32))},
    {root: 4, signature: await authority.sign(rootSeeds[4]!, policy, random(32))},
  ]);

  // The log: leaves, and the account map sorted by key.
  const leaves: Bytes[] = [];
  let map: {tag: Bytes; value: Bytes}[] = [];
  let lastEvent: Bytes = new Uint8Array(32);
  const record = async (accountId: Bytes, entries: readonly Published[]) => {
    const list = await keys.verifyDeviceList(entries);
    const hashes = await operator.hashes({accountId, era: list.era, seq: list.seq, entryHash: list.head, firstEntryHash: list.genesis});
    map = [...map.filter(entry => Buffer.compare(entry.tag, hashes.tag) !== 0), {tag: hashes.tag, value: hashes.value}].sort((a, b) => Buffer.compare(a.tag, b.tag));
    lastEvent = hashes.event;
    leaves.push(await operator.leaf(hashes.event, await operator.mapRoot(map)));
    return hashes.tag;
  };
  const checkpoint = async () => {
    const root = await operator.treeRoot(leaves);
    const {note, vkey} = await operator.signCheckpoint(logSeeds, origin, leaves.length, root, random(32));
    assert.match(vkey, /^keys\.example\/v2\+[0-9a-f]{8}\+/);
    const text = note.split('\n\n')[0] + '\n';
    const answer = cosign(text, Math.floor(NOW / 1000) - 5) + '\u2014 someone.else AAAAAAAAAAAAAAAA\n';
    const taken = await operator.witnessAnswer({origin, size: leaves.length, root}, witnessName, [{type: 4, key: witnessKey}], answer);
    assert.equal(taken.lines.length, 1);
    assert.equal(taken.ignored, 1);
    return utf8(note + taken.lines.map(item => item.line + '\n').join(''));
  };

  const directory = mkdtempSync(join(tmpdir(), 'ecpqai-ts-service-'));
  const bridges = [new ProcessBridge(), new ProcessBridge()];
  try {
    const users = [];
    for (const [index, bridge] of bridges.entries()) {
      const {client, created} = await MessagingClient.create(bridge, options(directory, 30 + index), NOW);
      const accountId = new Uint8Array(16).fill(30 + index);
      const tag = await record(accountId, [created.entry]);
      users.push({client, created, accountId, tag, peer: {accountId, deviceId: created.deviceId}});
    }
    const note = await checkpoint();
    for (const user of users) {
      await user.client.usePolicy(signed, roots, NOW);
      await user.client.useCheckpoint(note, [], NOW);
    }
    const [alice, bob] = [users[0]!, users[1]!];
    const proof = await operator.accountProof(map, bob.tag, lastEvent, leaves);
    await alice.client.acceptList(bob.accountId, [bob.created.entry], proof);
    await alice.client.acceptKeys(bob.peer, {setupKey: bob.created.setupKey, receiveKey: bob.created.receiveKey}, NOW);
    await bob.client.acceptList(alice.accountId, [alice.created.entry]);
    await bob.client.acceptKeys(alice.peer, {receiveKey: alice.created.receiveKey}, NOW);

    await alice.client.prepareSession(bob.peer, NOW);
    const sent = await alice.client.send(CONVERSATION, [bob.accountId], text('through a service made of the library'), NOW);
    await bob.client.receive({from: alice.peer, conversationId: CONVERSATION, messageId: sent.messageId, contentHash: sent.contentHash, packet: sent.packets[0]!.packet, knownAccount: true}, NOW);
    const content = await bob.client.read(sent.object, CONVERSATION, sent.messageId, alice.peer);
    assert.equal(Buffer.from(content.body).toString(), 'through a service made of the library');

    // A later checkpoint extends the first; the service proves it.
    const oldSize = leaves.length;
    await record(new Uint8Array(16).fill(99), [alice.created.entry].map(entry => entry)).catch(() => undefined);
    leaves.push(await operator.leaf(lastEvent, await operator.mapRoot(map)));
    const later = await checkpoint();
    await alice.client.useCheckpoint(later, await operator.consistencyProof(oldSize, leaves), NOW);
    await assert.rejects(alice.client.useCheckpoint(note, [], NOW), {status: 'rejected'});
    // The service checks a proof the way a client would, before serving it.
    const list = await keys.verifyDeviceList([bob.created.entry]);
    const root = await operator.treeRoot(leaves);
    const fresh = await operator.accountProof(map, bob.tag, lastEvent, leaves);
    await operator.verifyAccountProof(leaves.length, root, {accountId: bob.accountId, era: list.era, seq: list.seq, entryHash: list.head, firstEntryHash: list.genesis}, fresh);
    // A policy signed by two holders only, as with two stolen keys, is not accepted.
    const two = await authority.assemble(policy, [
      {root: 1, signature: await authority.sign(rootSeeds[1]!, policy, random(32))},
      {root: 3, signature: await authority.sign(rootSeeds[3]!, policy, random(32))},
    ]);
    await assert.rejects(keys.acceptPolicy(two, roots, 0, NOW), {status: 'rejected'});
  } finally {
    for (const bridge of bridges) bridge.close();
    rmSync(directory, {recursive: true, force: true});
  }
});

test('the messaging layer uses nothing Hermes lacks', () => {
  // React Native's engine has no TextDecoder, Buffer or Node modules.
  const directory = join(import.meta.dirname, '..', 'src', 'messaging');
  for (const file of readdirSync(directory)) {
    const source = readFileSync(join(directory, file), 'utf8');
    assert.doesNotMatch(source, /\bTextDecoder\b|\bTextEncoder\b|\bBuffer\b|from 'node:/, file);
  }
});

test('a service can check published keys and read object headers', {skip: skip || skipWasm}, async () => {
  const wasm = new Envelopes(await wasmBridge(readFileSync(WASM)));
  const {directory, alice, bob, close} = await world('inspect');
  try {
    const list = await wasm.verifyDeviceList(bob.entries);
    const identity = list.devices[0]!.identityPublicKey;
    const setup = await wasm.verifyPublishedKey('setup', identity, bob.setupKey);
    assert.deepEqual(setup.accountId, bob.accountId);
    assert.deepEqual(setup.deviceId, bob.peer.deviceId);
    const receive = await wasm.verifyPublishedKey('receive', identity, bob.receiveKey);
    assert.deepEqual(receive.deviceId, bob.peer.deviceId);
    assert.ok(receive.notAfter > receive.notBefore);
    // Another device's identity key, a swapped kind and a changed key are refused.
    const other = (await wasm.verifyDeviceList(alice.entries)).devices[0]!.identityPublicKey;
    await assert.rejects(wasm.verifyPublishedKey('setup', other, bob.setupKey), {status: 'rejected'});
    await assert.rejects(wasm.verifyPublishedKey('receive', identity, bob.setupKey));
    const changed = Uint8Array.from(bob.receiveKey.encoded);
    changed[changed.length - 1]! ^= 1;
    await assert.rejects(wasm.verifyPublishedKey('receive', identity, {encoded: changed, signature: bob.receiveKey.signature}), {status: 'rejected'});

    await alice.client.prepareSession(bob.peer, NOW);
    const sent = await alice.client.send(CONVERSATION, [bob.accountId], text('header in clear, body not'), NOW);
    const header = await wasm.inspectObject(sent.object);
    assert.deepEqual(header.conversationId, CONVERSATION);
    assert.deepEqual(header.messageId, sent.messageId);
    assert.deepEqual(header.contentHash, sent.contentHash);
    assert.deepEqual(header.from, alice.peer);
    await assert.rejects(wasm.inspectObject(sent.object.subarray(0, 20)));
  } finally {
    close();
    rmSync(directory, {recursive: true, force: true});
  }
});

test('a device proves to a service that it holds its identity key', {skip: skip || skipWasm}, async () => {
  const wasm = new Envelopes(await wasmBridge(readFileSync(WASM)));
  const {directory, alice, bob, close} = await world('proof');
  try {
    const challenge = utf8('bind this device, at this time');
    const proof = await alice.client.proveDevice(challenge);
    const listed = (await wasm.verifyDeviceList(alice.entries)).devices[0]!.identityPublicKey;
    assert.deepEqual(proof.identityPublicKey, listed);
    assert.equal(await wasm.verifySignature(listed, SERVICE_PROOF_PURPOSE, challenge, proof.signature), true);
    // Not for another value, another device, or another purpose.
    assert.equal(await wasm.verifySignature(listed, SERVICE_PROOF_PURPOSE, utf8('something else'), proof.signature), false);
    const other = (await wasm.verifyDeviceList(bob.entries)).devices[0]!.identityPublicKey;
    assert.equal(await wasm.verifySignature(other, SERVICE_PROOF_PURPOSE, challenge, proof.signature), false);
    assert.equal(await wasm.verifySignature(listed, 'receive key', challenge, proof.signature), false);
    await assert.rejects(alice.client.proveDevice(new Uint8Array()), {status: 'input'});
  } finally {
    close();
    rmSync(directory, {recursive: true, force: true});
  }
});

test('the ceremony tool makes keys and a policy that clients accept', {skip: skipWasm || (existsSync(join(import.meta.dirname, '..', 'dist', 'messaging', 'index.js')) && existsSync(join(import.meta.dirname, '..', 'wasm', 'ecpqai-verify.wasm')) ? false : 'the package is not built')}, async () => {
  const directory = mkdtempSync(join(tmpdir(), 'ecpqai-ceremony-'));
  const tool = (...args: string[]) => spawnSync(process.execPath, [join(import.meta.dirname, '..', 'tools', 'ceremony.mjs'), ...args], {cwd: directory, encoding: 'utf8'});
  const field = (output: string, name: string) => output.split('\n').find(line => line.startsWith(`${name}: `))!.slice(name.length + 2);
  try {
    const roots = [0, 1, 2, 3, 4].map(index => {
      const made = tool('root-new', `root-${index}.seed`);
      assert.equal(made.status, 0, made.stderr);
      // A secret file is the owner's alone and is never written twice.
      assert.equal(statSync(join(directory, `root-${index}.seed`)).mode & 0o777, 0o600);
      assert.equal(tool('root-new', `root-${index}.seed`).status, 1);
      assert.equal(field(tool('root-public', `root-${index}.seed`).stdout, 'public key'), field(made.stdout, 'public key'));
      return field(made.stdout, 'public key');
    });
    assert.equal(new Set(roots).size, 5);
    // A log that witnesses already know keeps its Ed25519 key, and with it the line they hold.
    const known = createPrivateKey({key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 0x5a)]), format: 'der', type: 'pkcs8'});
    const knownKey = createPublicKey(known).export({format: 'der', type: 'spki'}).subarray(12);
    writeFileSync(join(directory, 'old-log.seed'), Buffer.alloc(32, 0x5a));
    assert.equal(tool('log-continue', 'old-log.seed', 'continued.seed').status, 0);
    assert.equal(statSync(join(directory, 'continued.seed')).mode & 0o777, 0o600);
    const continued = field(tool('log-public', 'continued.seed', 'keys.example/v1').stdout, 'for witnesses');
    const keyId = createHash('sha256').update('keys.example/v1').update('\n').update(Uint8Array.of(1)).update(knownKey).digest().subarray(0, 4).toString('hex');
    assert.equal(continued, `keys.example/v1+${keyId}+${Buffer.concat([Uint8Array.of(1), knownKey]).toString('base64')}`);
    assert.equal(tool('log-new', 'log.seed').status, 0);
    const log = tool('log-public', 'log.seed', 'keys.example/v2');
    assert.match(field(log.stdout, 'for witnesses'), /^keys\.example\/v2\+[0-9a-f]{8}\+/);
    const now = Date.now();
    writeFileSync(join(directory, 'policy.json'), JSON.stringify({
      serial: 1, issued: new Date(now - DAY).toISOString(), expires: new Date(now + 60 * DAY).toISOString(),
      writeSuites: [1], readSuites: [1], minProtocolVersion: 1, deepStepDays: 0,
      logKeys: [{origin: 'keys.example/v2', key: field(log.stdout, 'public key'), notBefore: now - DAY, notAfter: now + 60 * DAY}],
      witnesses: [{name: 'w.example/one', operator: 1, type: 4, key: Buffer.alloc(32, 9).toString('base64')}],
      quorum: 1, quorumPostQuantum: 0, quorumBoth: 0,
    }));
    writeFileSync(join(directory, 'roots.json'), JSON.stringify(roots));
    assert.equal(tool('policy-encode', 'policy.json', 'policy.bin').status, 0);
    for (const index of [0, 1, 3]) assert.equal(tool('policy-sign', `root-${index}.seed`, 'policy.bin', `signature-${index}`).status, 0);
    // Two signatures are not enough; three are; a signature under the wrong index is not; an index past the fifth root is refused.
    assert.equal(tool('policy-assemble', 'policy.bin', 'two.signed', '1=signature-1', '3=signature-3').status, 0);
    assert.equal(tool('policy-verify', 'two.signed', 'roots.json').status, 1);
    assert.equal(tool('policy-assemble', 'policy.bin', 'wrong.signed', '0=signature-0', '2=signature-1', '3=signature-3').status, 0);
    assert.equal(tool('policy-verify', 'wrong.signed', 'roots.json').status, 1);
    assert.equal(tool('policy-assemble', 'policy.bin', 'past.signed', '5=signature-0').status, 1);
    assert.equal(tool('policy-assemble', 'policy.bin', 'policy.signed', '0=signature-0', '1=signature-1', '3=signature-3').status, 0);
    const verified = tool('policy-verify', 'policy.signed', 'roots.json');
    assert.equal(verified.status, 0, verified.stderr);
    assert.match(verified.stdout, /^accepted: serial 1, expires /);
    assert.equal(field(tool('root-set', 'roots.json').stdout, 'root set'), Buffer.from(rootSetId(roots.map(key => new Uint8Array(Buffer.from(key, 'base64'))))).toString('hex'));

    // A real client accepts it too.
    const bridge = new ProcessBridge();
    try {
      const {client} = await MessagingClient.create(bridge, options(directory, 71), now);
      await client.usePolicy(new Uint8Array(readFileSync(join(directory, 'policy.signed'))), roots.map(key => new Uint8Array(Buffer.from(key, 'base64'))), now);
    } finally {
      bridge.close();
    }
  } finally {
    rmSync(directory, {recursive: true, force: true});
  }
});

test('refresh anchors each update and resumes from the verified checkpoint', {skip}, async () => {
  const {directory, service, alice, close} = await world('refresh');
  let extra: User | undefined;
  try {
    const before = await alice.client.state();
    extra = await createUser(directory, 3, service);
    const generations: number[] = [];
    const api = {
      policy: async () => service.policy,
      checkpoint: () => service.note(NOW),
      consistency: (size: number) => service.consistency(size),
    };
    const driver = new MessagingDriver(alice.client, api as ServiceClient, alice.peer, {
      now: () => NOW, roots: service.roots, saveGeneration: async generation => { generations.push(generation); },
      load: async () => undefined, save: async () => {}, receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50}, onMessage: async () => {},
    });
    await driver.refresh();
    const after = await alice.client.state();
    assert.deepEqual(generations, [before.generation, before.generation + 1, after.generation]);
    assert.equal(after.generation, before.generation + 2);
    assert.equal(after.checkpointSize, extra.checkpointSize);
    await driver.refresh();
    assert.equal((await alice.client.state()).generation, after.generation);
  } finally {
    extra?.bridge.close();
    close();
  }
});

test('a membership chain limits who a conversation is sent to, and a service can read its entries', {skip: skip || skipWasm}, async () => {
  const wasm = new Envelopes(await wasmBridge(readFileSync(WASM)));
  const {alice, bob, close} = await world('membership');
  const group = new Uint8Array(16).fill(0xd1);
  const outsider = new Uint8Array(16).fill(0x0e);
  try {
    assert.equal(await alice.client.membership(group), undefined);
    const first = await alice.client.signMembership(group, [
      {kind: 'add', accountId: alice.accountId, role: 'administrator'},
      {kind: 'add', accountId: bob.accountId, role: 'member'},
    ], NOW);
    // What the service reads before appending it.
    const header = await wasm.inspectMembershipEntry(first);
    assert.deepEqual(header.conversationId, group);
    assert.equal(header.seq, 0);
    assert.deepEqual(header.previous, new Uint8Array(64));
    assert.deepEqual(header.signer, alice.peer);
    assert.equal(header.entryHash.length, 64);
    assert.deepEqual(header.changes, [
      {kind: 'add', accountId: alice.accountId, role: 'administrator'},
      {kind: 'add', accountId: bob.accountId, role: 'member'},
    ]);
    await assert.rejects(wasm.inspectMembershipEntry({encoded: first.encoded, signature: first.signature.subarray(1)}), {status: 'input'});

    assert.deepEqual(await alice.client.acceptMembership(group, [first], NOW), {seq: 0, actions: [], generation: (await alice.client.state()).generation});
    assert.equal((await bob.client.acceptMembership(group, [first], NOW)).seq, 0);
    const held = (await bob.client.membership(group))!;
    assert.equal(held.seq, 0);
    assert.deepEqual(held.head, header.entryHash);
    assert.equal(held.forked, false);
    assert.deepEqual(held.members, [{accountId: alice.accountId, role: 'administrator'}, {accountId: bob.accountId, role: 'member'}]);
    assert.deepEqual(held.former, []);

    // Nothing goes to an account outside the chain; Bob cannot add one.
    await alice.client.prepareSession(bob.peer, NOW);
    assert.equal((await alice.client.send(group, [alice.accountId, bob.accountId], text('members only'), NOW)).packets.length, 1);
    await assert.rejects(alice.client.send(group, [alice.accountId, bob.accountId, outsider], text('leak'), NOW), {status: 'rejected'});
    await assert.rejects(bob.client.signMembership(group, [{kind: 'add', accountId: outsider, role: 'member'}], NOW), {status: 'rejected'});

    // Alice makes Bob an administrator; Bob compares what Alice says she holds.
    const second = await alice.client.signMembership(group, [{kind: 'role', accountId: bob.accountId, role: 'administrator'}], NOW);
    assert.equal((await wasm.inspectMembershipEntry(second)).seq, 1);
    assert.equal((await alice.client.acceptMembership(group, [first, second], NOW)).seq, 1);
    const aliceHead = (await alice.client.membership(group))!.head.subarray(0, 16);
    assert.equal(await bob.client.observeMembership(group, 1, aliceHead), 'behind');
    assert.equal((await bob.client.acceptMembership(group, [second], NOW)).seq, 1);
    assert.equal(await bob.client.observeMembership(group, 1, aliceHead), 'same');
    assert.equal(await bob.client.observeMembership(group, 1, new Uint8Array(16)), 'fork');
    assert.equal((await bob.client.membership(group))!.forked, true);
    await bob.client.prepareSession(alice.peer, NOW);
    await assert.rejects(bob.client.send(group, [alice.accountId, bob.accountId], text('stopped'), NOW), {status: 'state'});
    await bob.client.forgetMembership(group);
    assert.equal(await bob.client.membership(group), undefined);
  } finally {
    close();
  }
});
