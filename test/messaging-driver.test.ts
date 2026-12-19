// The driver's removal journal against a scripted client and service: what it does when the
// service's history moved on under a removal it had not finished.
import test from 'node:test';
import assert from 'node:assert/strict';
import {MEMBERSHIP_PAGE, MessagingDriver, type DriverOptions} from '../src/messaging/driver.js';
import type {MessagingClient} from '../src/messaging/client.js';
import type {ServiceClient} from '../src/messaging/service.js';
import {frame, number} from '../src/messaging/wire.js';
import {encodeBase64} from '../src/core/base64.js';
import {rootSetId} from '../src/messaging/root-set.js';
import {EcPqaiError} from '../src/messaging/bridge.js';

const REMOVED = '0a'.repeat(16);
const bytes = (value: number) => new Uint8Array(32).fill(value);
const ROOTS = [0x61, 0x62, 0x63, 0x64, 0x65].map(bytes);
const ROOT_SET_VECTOR = '3ba9755612e3787fe7cca014c20aae77';

function world(history: {epoch: number; check: Uint8Array}) {
  const calls: string[] = [];
  const saved = new Map<string, string>();
  let rotations = 0;
  // The client: rotating gives the next epoch after the one it last confirmed.
  let confirmed = history.epoch;
  const client = {
    maintenance: async () => ({rotateHistory: false, policyExpired: false, generation: 1}),
    removeDevice: async () => {
      calls.push('removeDevice');
      return {entry: {encoded: bytes(1), signature: bytes(2)}, generation: 2};
    },
    rotateHistory: async () => {
      rotations += 1;
      calls.push(`rotateHistory -> ${confirmed + 1}`);
      return {newEpoch: confirmed + 1, check: bytes(0x40 + rotations), link: bytes(0x50 + rotations), packets: [], generation: 3};
    },
    confirmHistory: async (epoch: number, check: Uint8Array) => {
      calls.push(`confirmHistory ${epoch}:${check[0]!.toString(16)}`);
      confirmed = epoch;
      return 4;
    },
  };
  const api = {
    pendingRemovals: async () => [Uint8Array.from(Buffer.from(REMOVED, 'hex'))],
    appendEntry: async () => ({era: 0, seq: 1}),
    history: async () => ({...history}),
    rotateHistory: async (fromEpoch: number, check: Uint8Array) => {
      calls.push(`service rotate ${fromEpoch} -> ${fromEpoch + 1}`);
      if (fromEpoch !== history.epoch) throw new Error('stale epoch');
      history.epoch = fromEpoch + 1;
      history.check = check;
    },
    putDetached: async () => {},
    emptiedAt: async () => undefined,
  };
  const host: DriverOptions = {
    now: () => 1_800_000_000_000,
    roots: ROOTS,
    saveGeneration: async () => {},
    load: async name => saved.get(name),
    save: async (name, value) => { saved.set(name, value); },
    receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50},
    onMessage: async () => {},
  };
  const self = {accountId: bytes(9).subarray(0, 16), deviceId: bytes(8).subarray(0, 16)};
  const driver = new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, self, host);
  return {driver, calls, saved, history};
}

test('a removal whose rotation lost to another device rotates again from the service epoch', async () => {
  // This device removed a device and rotated to epoch 3 (check 0x41), then stopped before the
  // service took it. Meanwhile another device moved the service to epoch 3 with its own key.
  const {driver, calls, saved, history} = world({epoch: 3, check: bytes(0x99)});
  const record = encodeBase64(frame([number(3), bytes(0x41), bytes(0x51)]));
  saved.set('removing-device', `${REMOVED}:${record}`);

  // The rotation in the journal can no longer be published: the run fails, and says so.
  await assert.rejects(driver.maintain(true), /differs from service history/u);
  // It does not fail the same way forever: the next run takes the service's epoch first (the
  // other device's key reaches this one on a session) and rotates on top of it, so a device
  // removed before that rotation cannot follow the history past it.
  calls.length = 0;
  await driver.maintain(true);
  assert.deepEqual(calls, ['removeDevice', 'confirmHistory 3:99', 'rotateHistory -> 4', 'service rotate 3 -> 4', `confirmHistory 4:${(0x41 + 0).toString(16)}`]);
  assert.equal(history.epoch, 4);
  assert.equal(saved.get('removing-device'), '');
});

test('a removal never rotates over a rotation it has not confirmed', async () => {
  // The service is at epoch 3 from another device, and this device cannot confirm it yet: the
  // key has not arrived. The removal waits instead of replacing that pending key with its own.
  const {driver, calls, saved} = world({epoch: 3, check: bytes(0x99)});
  const confirm = (driver as unknown as {client: {confirmHistory: unknown}}).client;
  confirm.confirmHistory = async () => { calls.push('confirmHistory refused'); throw new Error('waiting for the history key'); };
  saved.set('removing-device', REMOVED);
  await assert.rejects(driver.maintain(true), /waiting for the history key/u);
  assert(!calls.some(call => call.startsWith('rotateHistory')), calls.join(', '));
  assert.equal(saved.get('removing-device'), REMOVED);
});

test('packets the core kept are tried again after the application restarts', async () => {
  // A packet of Alice waited and the core kept it; the application then restarted, so this
  // driver never saw it wait. Alice's next packet must still bring the kept one back.
  const alice = {accountId: bytes(1).subarray(0, 16), deviceId: bytes(2).subarray(0, 16)};
  const kept = bytes(7).subarray(0, 8);
  const retried: string[] = [];
  const notices: string[] = [];
  let detached = 0;
  const client = {
    receive: async () => ({generation: 2, actions: []}),
    read: async () => ({contentType: 1, sentAt: 0, body: new Uint8Array()}),
    state: async () => ({generation: 3}),
    waitingSessions: async (from: {accountId: Uint8Array}) => (from.accountId[0] === 1 ? [kept] : []),
    retry: async (_from: unknown, sid: Uint8Array) => { retried.push(Buffer.from(sid).toString('hex')); return []; },
    // The kept packet is a detached one: it is processed once, then nothing is left.
    retryDetached: async () => (detached++ === 0 ? [{notice: {kind: 'session-dropped'}, actions: []}] : []),
  };
  let delivered = false;
  const api = {
    queue: async () => {
      if (delivered) return [];
      delivered = true;
      return [{reference: 1, from: alice, conversationId: bytes(3).subarray(0, 16), messageId: bytes(4).subarray(0, 16), contentHash: new Uint8Array(64), packet: new Uint8Array(80), deleted: false, epoch: 0}];
    },
    acknowledge: async () => {},
    object: async () => new Uint8Array(),
    acceptances: async () => [],
  };
  const host: DriverOptions = {
    now: () => 1_800_000_000_000,
    roots: ROOTS,
    saveGeneration: async () => {},
    load: async () => undefined,
    save: async () => {},
    receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50},
    onMessage: async () => {},
    onNotice: async (_from, notice) => { notices.push(notice.kind); },
  };
  const self = {accountId: bytes(9).subarray(0, 16), deviceId: bytes(8).subarray(0, 16)};
  const driver = new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, self, host);
  assert.equal(await driver.pump(), 1);
  // Messages and detached packets are tried until neither brings anything.
  assert.deepEqual(retried, [Buffer.from(kept).toString('hex'), Buffer.from(kept).toString('hex')]);
  assert.deepEqual(notices, ['session-dropped']);
});

test('a deleted message the core keeps waiting is still reported as deleted', async () => {
  const alice = {accountId: bytes(1).subarray(0, 16), deviceId: bytes(2).subarray(0, 16)};
  const deleted: string[] = [];
  const order: string[] = [];
  const client = {
    receiveDeleted: async () => { throw new EcPqaiError('waiting'); },
    state: async () => ({generation: 3}),
    waitingSessions: async () => [],
    recipients: async () => [],
    acceptList: async () => ({generation: 1, newEra: false, added: [], removed: []}),
  };
  let delivered = false;
  const api = {
    queue: async () => {
      if (delivered) return [];
      delivered = true;
      return [{reference: 1, from: alice, conversationId: bytes(3).subarray(0, 16), messageId: bytes(4).subarray(0, 16), contentHash: new Uint8Array(64), packet: new Uint8Array(80), deleted: true, epoch: 0}];
    },
    acknowledge: async () => { order.push('ack'); },
    acceptances: async () => [],
    accountProof: async () => undefined,
    policy: async () => new Uint8Array(),
  };
  const host: DriverOptions = {
    now: () => 1_800_000_000_000,
    roots: ROOTS,
    saveGeneration: async generation => { order.push(String(generation)); },
    load: async () => undefined,
    save: async () => {},
    receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50},
    onMessage: async () => {},
    onDeleted: async message => { deleted.push(Buffer.from(message.messageId).toString('hex')); },
  };
  const self = {accountId: bytes(9).subarray(0, 16), deviceId: bytes(8).subarray(0, 16)};
  const driver = new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, self, host);
  // Learning the sender is not what this checks.
  (driver as unknown as {learn: () => Promise<undefined>}).learn = async () => undefined;
  assert.equal(await driver.pump(), 1);
  assert.deepEqual(order.slice(0, 2), ['3', 'ack']);
  delivered = false;
  host.saveGeneration = async () => { throw new Error('storage unavailable'); };
  await assert.rejects(driver.pump(), /storage unavailable/u);
  assert.equal(order.filter(entry => entry === 'ack').length, 1);
  assert.deepEqual(deleted, [Buffer.from(bytes(4).subarray(0, 16)).toString('hex')]);
});

test('the driver asks for the policy of its own root set', async () => {
  const asked: string[] = [];
  const client = {
    state: async () => ({restored: false, generation: 1, checkpointSize: 0}),
    usePolicy: async (_policy: Uint8Array, roots: readonly Uint8Array[]) => { assert.equal(roots, ROOTS); return 2; },
  };
  const api = {
    policy: async (rootSet?: Uint8Array) => { asked.push(Buffer.from(rootSet ?? []).toString('hex')); return bytes(7); },
    checkpoint: async () => ({note: Uint8Array.from(Buffer.from('keys.example/v1\n0\n')), size: 0}),
  };
  const host: DriverOptions = {
    now: () => 1_800_000_000_000, roots: ROOTS, saveGeneration: async () => {}, load: async () => undefined,
    save: async () => {}, receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50}, onMessage: async () => {},
  };
  const self = {accountId: bytes(9).subarray(0, 16), deviceId: bytes(8).subarray(0, 16)};
  await new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, self, host).refresh();
  assert.deepEqual(asked, [Buffer.from(rootSetId(ROOTS)).toString('hex')]);
});

test('a root set is named by its five keys in order', () => {
  const id = rootSetId(ROOTS);
  assert.equal(id.length, 16);
  assert.deepEqual(rootSetId(ROOTS.map(key => Uint8Array.from(key))), id);
  assert.notDeepEqual(rootSetId([...ROOTS].reverse()), id);
  assert.notDeepEqual(rootSetId([...ROOTS.slice(0, 4), bytes(0x66)]), id);
  // A fixed vector, so that a service computing it on its own side agrees.
  assert.equal(Buffer.from(rootSetId([1, 2, 3, 4, 5].map(fill => new Uint8Array(32).fill(fill)))).toString('hex'), ROOT_SET_VECTOR);
  assert.throws(() => rootSetId(ROOTS.slice(0, 4)), TypeError);
  assert.throws(() => rootSetId([...ROOTS.slice(0, 4), Uint8Array.from(ROOTS[0]!)]), /must be distinct/);
  assert.throws(() => rootSetId([...ROOTS.slice(0, 4), new Uint8Array()]), TypeError);
});

test('one durable receive window spans queue routes and preserves room for other accounts', async () => {
  let now = 1000;
  const storage = new Map<string, string>();
  const host: DriverOptions = {
    now: () => now, roots: ROOTS, saveGeneration: async () => {}, onMessage: async () => {},
    receiveBudget: {perDevice: 2, perAccount: 1, windowMs: 100},
    load: async name => storage.get(name), save: async (name, value) => { storage.set(name, value); },
  };
  const peer = (id: number) => ({accountId: bytes(id).slice(0, 16), deviceId: bytes(2).slice(0, 16)});
  const message = {conversationId: bytes(3), messageId: bytes(4), contentHash: bytes(5), deleted: true};
  const page = [{reference: 1, from: peer(1)}, {...message, reference: 2, from: peer(1)},
    {...message, reference: 3, from: peer(2)}, {reference: 4, from: peer(3)}];
  const ack: number[] = [];
  const api = {
    queue: async () => page.filter(item => !ack.includes(item.reference)),
    acknowledge: async (ref: number) => { ack.push(ref); }, acceptances: async () => [],
  };
  const receive = async () => ({generation: 1, actions: []});
  const client = {receiveDeleted: receive, receiveDetached: receive};
  const restart = () => new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, peer(9), host);
  await assert.rejects(restart().pump(), {retryAt: 1100});
  assert.deepEqual(ack, [1, 3]);
  await assert.rejects(restart().pump(), {retryAt: 1100});
  assert.deepEqual(ack, [1, 3]);
  now = 1100;
  assert.equal(await restart().pump(), 2);
  assert.deepEqual(ack, [1, 3, 2, 4]);
});

test('a deferred retry resumes at the next session after restart without another delivery', async () => {
  let now = 1000;
  const storage = new Map<string, string>();
  const host: DriverOptions = {
    now: () => now, roots: ROOTS, saveGeneration: async () => {}, onMessage: async () => {},
    receiveBudget: {perDevice: 2, perAccount: 2, windowMs: 100},
    load: async name => storage.get(name), save: async (name, value) => { storage.set(name, value); },
  };
  const from = {accountId: bytes(1).slice(0, 16), deviceId: bytes(2).slice(0, 16)};
  const tried: number[] = [];
  let ack = false;
  const api = {
    queue: async () => ack ? [] : [{reference: 1, from, conversationId: bytes(3), messageId: bytes(4), contentHash: bytes(5)}],
    acknowledge: async () => { ack = true; }, acceptances: async () => [], object: async () => bytes(7),
  };
  const client = {
    receive: async () => ({generation: 1, actions: []}), read: async () => ({}),
    waitingSessions: async () => [bytes(6).slice(0, 8), bytes(7).slice(0, 8)],
    state: async () => ({generation: 2}),
    retry: async (_peer: unknown, sid: Uint8Array) => { tried.push(sid[0]!); return []; },
    retryDetached: async () => [],
  };
  const restart = () => new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, from, host);
  await assert.rejects(restart().pump(), {retryAt: 1100});
  assert.deepEqual(tried, [6]);
  now = 1100;
  assert.equal(await restart().pump(), 0);
  assert.deepEqual(tried, [6, 7]);
  assert.equal(storage.get('deferred-retry'), '');
});

test('deferred retries allow other accounts through and survive together across restarts', async () => {
  let now = 1000;
  const storage = new Map<string, string>();
  const host: DriverOptions = {
    now: () => now, roots: ROOTS, saveGeneration: async () => {}, onMessage: async () => {},
    receiveBudget: {perDevice: 6, perAccount: 1, windowMs: 100},
    load: async name => storage.get(name), save: async (name, value) => { storage.set(name, value); },
  };
  const peer = (id: number) => ({accountId: bytes(id), deviceId: bytes(2).slice(0, 16)});
  const ack: number[] = [], retried: number[] = [];
  const queue = [1, 2].map(id => ({reference: id, from: peer(id), conversationId: bytes(3),
    messageId: bytes(4), contentHash: bytes(5)}));
  let available = 1;
  const api = {
    queue: async () => queue.slice(0, available).filter(i => !ack.includes(i.reference)),
    acknowledge: async (ref: number) => { ack.push(ref); }, acceptances: async () => [], object: async () => bytes(7),
  };
  let fail = true;
  const client = {
    receive: async () => ({generation: 1, actions: []}), read: async () => ({}),
    waitingSessions: async () => [bytes(6).slice(0, 8)], state: async () => ({generation: 2}),
    retry: async (from: ReturnType<typeof peer>) => {
      if (fail) throw new EcPqaiError('storage');
      retried.push(from.accountId[0]!);
      if (from.accountId[0] === 1) throw new EcPqaiError('rejected');
      return [];
    },
    retryDetached: async () => [],
  };
  const restart = () => new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, peer(9), host);
  await assert.rejects(restart().pump(), {retryAt: 1100});
  available = 2;
  now = 1010;
  await assert.rejects(restart().pump(), {retryAt: 1100});
  assert.deepEqual(ack, [1, 2]);
  now = 1110;
  await assert.rejects(restart().pump(), {status: 'storage'});
  fail = false;
  now = 1210;
  assert.equal(await restart().pump(), 0);
  assert.deepEqual(retried, [1, 2]);
  assert.equal(storage.get('deferred-retry'), '');
});

// Membership chains: what the driver fetches, signs and appends around the core.

function membershipWorld(options: {conflicts?: number; fetchFirst?: boolean} = {}) {
  const calls: string[] = [];
  const service: {encoded: Uint8Array; signature: Uint8Array}[] = [];
  let held = -1;
  let forked = false;
  let conflicts = options.conflicts ?? 0;
  let fetchFirst = options.fetchFirst ?? false;
  const entry = (seq: number) => ({encoded: Uint8Array.of(seq), signature: Uint8Array.of(0xee, seq)});
  const state = () => (held < 0 ? undefined : {seq: held, head: bytes(held + 1), forked, members: [], former: []});
  const client = {
    state: async () => ({restored: false, generation: 1, checkpointSize: 0}),
    usePolicy: async () => 1,
    membership: async () => state(),
    acceptMembership: async (_conversation: Uint8Array, entries: {encoded: Uint8Array}[]) => {
      calls.push(`accept ${entries.map(item => item.encoded[0]).join(',')}`);
      if (fetchFirst) {
        fetchFirst = false;
        return {actions: [{kind: 'fetch-list', accountId: bytes(5).subarray(0, 16)}], generation: 2};
      }
      held = entries[entries.length - 1]!.encoded[0]!;
      return {seq: held, actions: [], generation: 3};
    },
    signMembership: async () => {
      calls.push(`sign ${held + 1}`);
      return entry(held + 1);
    },
    observeMembership: async (_conversation: Uint8Array, seq: number, head: Uint8Array) => {
      if (seq > held) return 'behind';
      if (head[0] !== seq + 1) {
        forked = true;
        return 'fork';
      }
      return 'same';
    },
  };
  const api = {
    policy: async () => bytes(1),
    checkpoint: async () => ({note: Uint8Array.from(Buffer.from('origin\n0\nroot\n')), size: 0}),
    accountProof: async () => {
      calls.push('learn');
      return undefined;
    },
    membershipEntries: async (_conversation: Uint8Array, fromSeq: number, count: number) => {
      calls.push(`get ${fromSeq}`);
      return service.slice(fromSeq, fromSeq + count);
    },
    appendMembership: async (_conversation: Uint8Array, signed: {encoded: Uint8Array; signature: Uint8Array}) => {
      if (conflicts > 0) {
        conflicts -= 1;
        // Another administrator wrote first.
        service.push(entry(service.length));
        calls.push('conflict');
        throw Object.assign(new Error('conflict'), {status: 409});
      }
      if (signed.encoded[0] !== service.length) throw new Error('not the next entry');
      service.push(signed);
      calls.push(`append ${signed.encoded[0]}`);
      return {seq: signed.encoded[0]!};
    },
  };
  const forks: number[] = [];
  const host: DriverOptions = {
    now: () => 1_800_000_000_000,
    roots: ROOTS,
    saveGeneration: async () => {},
    load: async () => undefined,
    save: async () => {},
    onMessage: async () => {},
    onMembershipFork: async () => { forks.push(held); },
  };
  const self = {accountId: bytes(9).subarray(0, 16), deviceId: bytes(8).subarray(0, 16)};
  const driver = new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, self, host);
  const conversation = bytes(0xd1).subarray(0, 16);
  return {driver, calls, service, forks, conversation, entry};
}

test('a membership change is signed on top of the chain the service holds', async () => {
  const {driver, calls, service, conversation} = membershipWorld({conflicts: 1});
  const changes = [{kind: 'add' as const, accountId: bytes(9).subarray(0, 16), role: 'administrator' as const}];
  // The first try loses to another administrator: the driver fetches that entry, accepts it
  // and signs again after it.
  const held = await driver.changeMembership(conversation, changes);
  assert.equal(held.seq, 1);
  assert.equal(service.length, 2);
  assert.deepEqual(calls, ['get 0', 'sign 0', 'conflict', 'get 0', 'accept 0', 'sign 1', 'append 1', 'accept 1']);
});

test('membership entries wait for the device lists of their signers', async () => {
  const {driver, calls, service, conversation, entry} = membershipWorld({fetchFirst: true});
  service.push(entry(0), entry(1));
  const held = await driver.syncMembership(conversation);
  assert.equal(held?.seq, 1);
  // The core asked for a list; the driver learned the account and tried again.
  assert.deepEqual(calls, ['get 0', 'accept 0,1', 'learn', 'get 0', 'accept 0,1']);
  // Nothing new: no call to the core.
  calls.length = 0;
  assert.equal((await driver.syncMembership(conversation))?.seq, 1);
  assert.deepEqual(calls, ['get 2']);
});

test('a chain longer than a page is fetched whole and accepted at once', async () => {
  const {driver, calls, service, conversation, entry} = membershipWorld();
  for (let seq = 0; seq < MEMBERSHIP_PAGE + 3; seq += 1) service.push(entry(seq % 256));
  await driver.syncMembership(conversation);
  // An entry of a removed device needs a later administrator's entry in the same acceptance,
  // which may be on the next page: both pages go to the core together.
  assert.deepEqual(calls.slice(0, 3), ['get 0', `get ${MEMBERSHIP_PAGE}`, `accept ${Array.from({length: MEMBERSHIP_PAGE + 3}, (_, seq) => seq % 256).join(',')}`]);
});

test('a page longer than asked for is refused before the chain is accepted', async () => {
  const {driver, calls, service, conversation, entry} = membershipWorld();
  for (let seq = 0; seq < 3; seq += 1) service.push(entry(seq));
  const world = driver as unknown as {api: {membershipEntries: (c: Uint8Array, from: number, count: number) => Promise<unknown[]>}};
  const honest = world.api.membershipEntries;
  // A service that ignores `count`.
  world.api.membershipEntries = async (c, from) => honest(c, from, MEMBERSHIP_PAGE + 1).then(() => Array.from({length: MEMBERSHIP_PAGE + 1}, () => service[0]));
  await assert.rejects(driver.syncMembership(conversation), /more membership entries than asked for/);
  assert.ok(!calls.some((call) => call.startsWith('accept')));
});

test('what a member holds is compared, fetched when newer and reported when forked', async () => {
  const {driver, service, forks, conversation, entry} = membershipWorld();
  service.push(entry(0));
  await driver.syncMembership(conversation);
  service.push(entry(1));
  // The member is ahead: the driver fetches the entry it lacks.
  assert.equal(await driver.observeMembership(conversation, 1, bytes(2).subarray(0, 16)), 'same');
  assert.deepEqual(forks, []);
  assert.equal(await driver.observeMembership(conversation, 1, bytes(7).subarray(0, 16)), 'fork');
  assert.deepEqual(forks, [1]);
});
