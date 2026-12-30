// The pump against a scripted client and service: which requests it makes at once, which it
// no longer makes, and what still happens when one of them fails.
import test from 'node:test';
import assert from 'node:assert/strict';
import {MessagingDriver, QUEUE_PAGE, type DriverOptions} from '../src/messaging/driver.js';
import type {MessagingClient} from '../src/messaging/client.js';
import type {QueueItem, ServiceClient} from '../src/messaging/service.js';
import {ReceiveDeferred} from '../src/messaging/receive-budget.js';
import {EcPqaiError} from '../src/messaging/bridge.js';

const bytes = (value: number, length = 16) => new Uint8Array(length).fill(value);
const alice = {accountId: bytes(1), deviceId: bytes(2)};
const self = {accountId: bytes(9), deviceId: bytes(8)};
const item = (reference: number): QueueItem => ({
  reference, from: alice, conversationId: bytes(3), messageId: bytes(reference + 10),
  contentHash: bytes(5, 64), packet: bytes(6, 80), deleted: false, epoch: 0,
});

// A gate opened by hand: a request that waits on it is still running.
function gate() {
  let open!: () => void;
  const opened = new Promise<void>(resolve => { open = resolve; });
  return {open, opened};
}

type Options = {
  events?: string[];
  // The device's durable storage: a new driver over the same map is the application restarted.
  store?: Map<string, string>;
  actions?: unknown[];
  accepted?: (epoch: number) => Promise<number>;
  saveGeneration?: () => Promise<void>;
  // Writes that fail, by storage name.
  failSave?: (name: string) => boolean;
  // Whether the core's client is open: a closed one answers 'state' to everything.
  open?: () => boolean;
};

function setup(api: Record<string, unknown>, options: Options | string[] = {}) {
  const {events = [], store = new Map<string, string>(), actions = [], accepted, saveGeneration, failSave, open} =
    Array.isArray(options) ? {events: options} : options;
  const closed = () => (open ? !open() : false);
  const client = {
    receive: async () => { events.push('receive'); return {generation: 2, actions}; },
    read: async (object: Uint8Array) => { events.push(`read:${object[0]}`); return {contentType: 1, sentAt: 0, body: new Uint8Array()}; },
    waitingSessions: async () => [],
    accepted: async (_device: unknown, epoch: number) => {
      events.push(`accepted:${epoch}`);
      if (closed()) throw new EcPqaiError('state');
      return accepted ? accepted(epoch) : 4;
    },
    state: async () => {
      if (closed()) throw new EcPqaiError('state');
      return {generation: 4};
    },
  };
  const host: DriverOptions = {
    now: () => 1_800_000_000_000,
    roots: [],
    saveGeneration: saveGeneration ?? (async () => {}),
    load: async name => store.get(name),
    save: async (name, value) => {
      if (failSave?.(name)) throw new Error(`cannot write ${name}`);
      store.set(name, value);
    },
    receiveBudget: {windowMs: 1000, perDevice: 1000, perAccount: 1000},
    onMessage: async () => { events.push('message'); },
    onAlert: async reason => { events.push(`alert:${String(reason)}`); },
  };
  return new MessagingDriver(client as unknown as MessagingClient, {acceptances: async () => [], ...api} as unknown as ServiceClient, self, host);
}

test('the acknowledgement and the object are asked for at once, and the message waits for both', async () => {
  const events: string[] = [];
  const objectAsked = gate();
  const ackDone = gate();
  let served = false;
  const driver = setup({
    queue: async () => (served ? [] : (served = true, [item(1)])),
    // It answers only once the object was asked for too: a pump that waited for it first would
    // never ask, and the test would time out.
    acknowledge: async () => { events.push('ack'); await objectAsked.opened; events.push('ack:done'); ackDone.open(); },
    object: async () => { events.push('object'); objectAsked.open(); return bytes(7); },
  }, events);
  assert.equal(await driver.pump(), 1);
  assert.deepEqual(events, ['receive', 'ack', 'object', 'ack:done', 'read:7', 'message']);
});

test('a failed acknowledgement stops the message even when its object came', async () => {
  const events: string[] = [];
  const driver = setup({
    queue: async () => [item(1)],
    acknowledge: async () => { throw new Error('acknowledge refused'); },
    object: async () => { events.push('object'); return bytes(7); },
  }, events);
  await assert.rejects(driver.pump(), /acknowledge refused/u);
  assert.deepEqual(events, ['receive', 'object']);
});

test('a failed object stops the message after the acknowledgement settled', async () => {
  const events: string[] = [];
  const driver = setup({
    queue: async () => [item(1)],
    acknowledge: async () => { await new Promise(resolve => setTimeout(resolve, 5)); events.push('ack:done'); },
    object: async () => { throw new Error('object unavailable'); },
  }, events);
  await assert.rejects(driver.pump(), /object unavailable/u);
  assert.deepEqual(events, ['receive', 'ack:done']);
});

test('a short page ends the pump without asking for an empty one', async () => {
  const pages: number[] = [];
  const driver = setup({
    queue: async (after: number, limit: number) => { pages.push(after, limit); return [item(1)]; },
    acknowledge: async () => {},
    object: async () => bytes(7),
  });
  assert.equal(await driver.pump(), 1);
  assert.deepEqual(pages, [0, QUEUE_PAGE]);
});

test('a full page is followed by another', async () => {
  let calls = 0;
  const acknowledged = new Set<number>();
  const full = Array.from({length: QUEUE_PAGE}, (_, index) => item(index + 1));
  const driver = setup({
    queue: async () => { calls++; return calls === 1 ? full : [item(QUEUE_PAGE + 1)]; },
    acknowledge: async (reference: number) => { acknowledged.add(reference); },
    object: async () => bytes(7),
  });
  assert.equal(await driver.pump(), QUEUE_PAGE + 1);
  assert.equal(calls, 2);
  assert.equal(acknowledged.size, QUEUE_PAGE + 1);
});

test('acceptances are asked for with the queue and recorded after it', async () => {
  const events: string[] = [];
  const queueDone = gate();
  const driver = setup({
    // The queue answers only once the reports were asked for.
    queue: async () => { events.push('queue'); await queueDone.opened; return []; },
    acceptances: async () => { events.push('acceptances'); queueDone.open(); return [{device: alice, epoch: 3}]; },
  }, events);
  assert.equal(await driver.pump(), 0);
  assert.deepEqual(events, ['acceptances', 'queue', 'accepted:3']);
});

test('reports taken from the service are recorded even when the queue stops', async () => {
  const events: string[] = [];
  const driver = setup({
    queue: async () => { throw new ReceiveDeferred(1234); },
    acceptances: async () => [{device: alice, epoch: 5}],
  }, events);
  await assert.rejects(driver.pump(), {retryAt: 1234});
  assert.deepEqual(events, ['accepted:5']);
});

test('a queue error and a failed report request are both reported, the queue first', async () => {
  const driver = setup({
    queue: async () => { throw new Error('queue unavailable'); },
    acceptances: async () => { throw new Error('reports unavailable'); },
  });
  await assert.rejects(driver.pump(), (error: unknown) => {
    assert.ok(error instanceof AggregateError);
    assert.deepEqual(error.errors.map(inner => (inner as Error).message), ['queue unavailable', 'reports unavailable']);
    return true;
  });
});

test('once the packet left the queue, its actions run even when the object does not come', async () => {
  const events: string[] = [];
  let failObject = true;
  let served = 0;
  const driver = setup({
    queue: async () => [item(++served)],
    acknowledge: async (reference: number) => { events.push(`ack:${reference}`); },
    object: async () => {
      if (failObject) throw new Error('object unavailable');
      return bytes(7);
    },
  }, {events, actions: [{kind: 'alert', reason: 'key-changed'}]});
  await assert.rejects(driver.pump(), /object unavailable/u);
  assert.deepEqual(events, ['receive', 'ack:1', 'alert:key-changed']);
  // The next pump goes on with the next packet.
  failObject = false;
  events.length = 0;
  assert.equal(await driver.pump(), 1);
  assert.deepEqual(events, ['receive', 'ack:2', 'alert:key-changed', 'read:7', 'message']);
});

test('a failed acknowledgement runs no action, as before', async () => {
  const events: string[] = [];
  const driver = setup({
    queue: async () => [item(1)],
    acknowledge: async () => { throw new Error('acknowledge refused'); },
    object: async () => bytes(7),
  }, {events, actions: [{kind: 'alert', reason: 'key-changed'}]});
  await assert.rejects(driver.pump(), /acknowledge refused/u);
  assert.deepEqual(events, ['receive']);
});

test('two reports: a failed first recording keeps both for the next pump', async () => {
  const events: string[] = [];
  const store = new Map<string, string>();
  let broken = true;
  const reports = [{device: alice, epoch: 6}, {device: alice, epoch: 7}];
  const driver = setup({
    queue: async () => [],
    acceptances: async () => reports.splice(0),
  }, {events, store, saveGeneration: async () => { if (broken) throw new Error('storage unavailable'); }});
  await assert.rejects(driver.pump(), /storage unavailable/u);
  assert.deepEqual(events, ['accepted:6']);
  assert.ok(store.get('accepted-reports'));
  broken = false;
  events.length = 0;
  assert.equal(await driver.pump(), 0);
  assert.deepEqual(events, ['accepted:6', 'accepted:7']);
  assert.equal(store.get('accepted-reports'), '');
});

test('a deferral and a failed recording: the deferral is thrown, the recording failure is its cause', async () => {
  const events: string[] = [];
  const store = new Map<string, string>();
  let broken = true;
  const reports = [{device: alice, epoch: 6}, {device: alice, epoch: 7}];
  const driver = setup({
    queue: async () => { if (broken) throw new ReceiveDeferred(99); return []; },
    acceptances: async () => reports.splice(0),
  }, {events, store, saveGeneration: async () => { if (broken) throw new Error('storage unavailable'); }});
  await assert.rejects(driver.pump(), (error: unknown) => {
    assert.ok(error instanceof ReceiveDeferred);
    assert.equal(error.retryAt, 99);
    assert.match((error.cause as Error).message, /storage unavailable/u);
    return true;
  });
  broken = false;
  events.length = 0;
  assert.equal(await driver.pump(), 0);
  assert.deepEqual(events, ['accepted:6', 'accepted:7']);
});

test('reports kept before the process ended are recorded by the next driver', async () => {
  const events: string[] = [];
  const kept = gate();
  // The device's storage, telling when the reports were written.
  const store = new class extends Map<string, string> {
    override set(name: string, value: string): this {
      super.set(name, value);
      if (name === 'accepted-reports') kept.open();
      return this;
    }
  }();
  const first = setup({
    // The queue never answers: the process ends during the pump.
    queue: () => new Promise(() => {}),
    acceptances: async () => [{device: alice, epoch: 8}, {device: alice, epoch: 9}],
  }, {events, store});
  void first.pump();
  await kept.opened;
  assert.deepEqual(events, []);
  const restarted = setup({queue: async () => []}, {events, store});
  assert.equal(await restarted.pump(), 0);
  assert.deepEqual(events, ['accepted:8', 'accepted:9']);
  assert.equal(store.get('accepted-reports'), '');
});

// 'state' from an open client: no session to that device any more. 'input': a report the core
// cannot read. Both are final, and the report leaves the journal.
for (const status of ['state', 'input'] as const) {
  test(`a report the core answers '${status}' to leaves the journal`, async () => {
    const events: string[] = [];
    const store = new Map<string, string>();
    const driver = setup({
      queue: async () => [],
      acceptances: async () => [{device: alice, epoch: 1}, {device: alice, epoch: 2}],
    }, {events, store, accepted: async epoch => { if (epoch === 1) throw new EcPqaiError(status); return 4; }});
    assert.equal(await driver.pump(), 0);
    assert.deepEqual(events, ['accepted:1', 'accepted:2']);
    assert.equal(store.get('accepted-reports'), '');
  });
}

test('a deferral with two other failures keeps both in its cause', async () => {
  const driver = setup({
    queue: async () => { throw new ReceiveDeferred(42); },
    acceptances: async () => { throw new Error('reports unavailable'); },
  }, {store: new Map([['accepted-reports', 'not-a-record']]), accepted: async () => { throw new Error('never called'); }});
  // The corrupt record is dropped, so only the request failed besides the deferral.
  await assert.rejects(driver.pump(), (error: unknown) => {
    assert.ok(error instanceof ReceiveDeferred);
    assert.match((error.cause as Error).message, /reports unavailable/u);
    return true;
  });
});

test('a corrupt journal record is dropped and later reports are still recorded', async () => {
  const events: string[] = [];
  const store = new Map([['accepted-reports', 'not-a-record']]);
  const driver = setup({
    queue: async () => [],
    acceptances: async () => [{device: alice, epoch: 4}],
  }, {events, store});
  assert.equal(await driver.pump(), 0);
  assert.deepEqual(events, ['accepted:4']);
  assert.equal(store.get('accepted-reports'), '');
});

test('reports the journal cannot keep are recorded from memory, and the failure is reported', async () => {
  const events: string[] = [];
  const driver = setup({
    queue: async () => [],
    acceptances: async () => [{device: alice, epoch: 6}, {device: alice, epoch: 7}],
  }, {events, failSave: name => name === 'accepted-reports'});
  await assert.rejects(driver.pump(), /cannot write accepted-reports/u);
  assert.deepEqual(events, ['accepted:6', 'accepted:7']);
});

test('the limit of the service contract: reports neither kept nor recorded are lost, and both failures are reported', async () => {
  // The service hands each report over once. If the journal cannot keep them and the core cannot
  // record them in the same pump, nothing is left to recover them from: the pump says so.
  const events: string[] = [];
  const store = new Map<string, string>();
  let broken = true;
  let reports = [{device: alice, epoch: 6}];
  const driver = setup({
    queue: async () => [],
    acceptances: async () => { const handed = reports; reports = []; return handed; },
  }, {events, store, failSave: name => broken && name === 'accepted-reports',
    saveGeneration: async () => { if (broken) throw new Error('storage unavailable'); }});
  await assert.rejects(driver.pump(), (error: unknown) => {
    assert.ok(error instanceof AggregateError);
    assert.deepEqual(error.errors.map(inner => (inner as Error).message), ['cannot write accepted-reports', 'storage unavailable']);
    return true;
  });
  broken = false;
  events.length = 0;
  assert.equal(await driver.pump(), 0);
  assert.deepEqual(events, []);
});

test('the limit of the service contract: a process that ends before the journal write keeps nothing', async () => {
  const events: string[] = [];
  const store = new Map<string, string>();
  let reports = [{device: alice, epoch: 8}];
  const handed = gate();
  const first = setup({
    queue: () => new Promise(() => {}),
    // Handed over by the service; the process ends before the journal is written.
    acceptances: async () => { const out = reports; reports = []; handed.open(); return new Promise<never>(() => { void out; }); },
  }, {events, store});
  void first.pump();
  await handed.opened;
  const restarted = setup({queue: async () => [], acceptances: async () => reports}, {events, store});
  assert.equal(await restarted.pump(), 0);
  assert.deepEqual(events, []);
  assert.equal(store.get('accepted-reports'), undefined);
});

test('a client that is not open keeps the report for the next pump', async () => {
  const events: string[] = [];
  const store = new Map<string, string>();
  let open = false;
  const driver = setup({
    queue: async () => [],
    acceptances: async () => (open ? [] : [{device: alice, epoch: 3}]),
  }, {events, store, open: () => open});
  await assert.rejects(driver.pump(), /EC-PQAI: state/u);
  assert.ok(store.get('accepted-reports'));
  open = true;
  events.length = 0;
  assert.equal(await driver.pump(), 0);
  assert.deepEqual(events, ['accepted:3']);
  assert.equal(store.get('accepted-reports'), '');
});

test('each report kept only in memory is tried on its own', async () => {
  const events: string[] = [];
  const driver = setup({
    queue: async () => [],
    acceptances: async () => [{device: alice, epoch: 6}, {device: alice, epoch: 7}],
  }, {events, failSave: name => name === 'accepted-reports',
    accepted: async epoch => { if (epoch === 6) throw new Error('storage unavailable'); return 4; }});
  await assert.rejects(driver.pump(), (error: unknown) => {
    assert.ok(error instanceof AggregateError);
    assert.deepEqual(error.errors.map(inner => (inner as Error).message), ['cannot write accepted-reports', 'storage unavailable']);
    return true;
  });
  assert.deepEqual(events, ['accepted:6', 'accepted:7']);
});
