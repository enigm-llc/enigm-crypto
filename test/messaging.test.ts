import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn, type ChildProcessWithoutNullStreams} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {
  EcPqaiError, Envelopes, MessagingClient, Verifier, frame, unframe, wasmBridge, type AccountProof, type Bridge, type Bytes,
  type Created, type Peer, type Published, type Sent,
} from '../src/messaging/index.ts';
import {chunks, number, toFlag, toNumber, utf8} from '../src/messaging/wire.ts';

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
    assert.equal(change.eraRejected, false);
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
    await assert.rejects(bridge.call(-1, new Uint8Array()), {status: 'failed'});
    assert.deepEqual(calls, [7, 1, 7, 4, 7, -1]);
    bridge.close();
    assert.equal(closed, 7);
    await assert.rejects(bridge.call(1, new Uint8Array()), {status: 'state'});
  } finally {
    delete host.__ecpqai;
  }
});

// The verifying part as WebAssembly. Build it with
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
