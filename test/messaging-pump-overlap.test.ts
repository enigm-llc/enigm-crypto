// The pump against a scripted client and service: which requests it makes at once, which it
// no longer makes, and what still happens when one of them fails.
import test from 'node:test';
import assert from 'node:assert/strict';
import {MessagingDriver, QUEUE_PAGE, type DriverOptions} from '../src/messaging/driver.js';
import type {MessagingClient} from '../src/messaging/client.js';
import type {QueueItem, ServiceClient} from '../src/messaging/service.js';
import {ReceiveDeferred} from '../src/messaging/receive-budget.js';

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

function setup(api: Record<string, unknown>, events: string[] = []) {
  const client = {
    receive: async () => { events.push('receive'); return {generation: 2, actions: []}; },
    read: async (object: Uint8Array) => { events.push(`read:${object[0]}`); return {contentType: 1, sentAt: 0, body: new Uint8Array()}; },
    waitingSessions: async () => [],
    accepted: async (_device: unknown, epoch: number) => { events.push(`accepted:${epoch}`); return 4; },
  };
  const host: DriverOptions = {
    now: () => 1_800_000_000_000,
    roots: [],
    saveGeneration: async () => {},
    load: async () => undefined,
    save: async () => {},
    receiveBudget: {windowMs: 1000, perDevice: 1000, perAccount: 1000},
    onMessage: async () => { events.push('message'); },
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

test('the queue error wins over a failed report request', async () => {
  const driver = setup({
    queue: async () => { throw new Error('queue unavailable'); },
    acceptances: async () => { throw new Error('reports unavailable'); },
  });
  await assert.rejects(driver.pump(), /queue unavailable/u);
});

test('a failed report request fails a pump that emptied the queue', async () => {
  const driver = setup({
    queue: async () => [],
    acceptances: async () => { throw new Error('reports unavailable'); },
  });
  await assert.rejects(driver.pump(), /reports unavailable/u);
});
