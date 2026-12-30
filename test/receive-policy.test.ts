import test from 'node:test';
import assert from 'node:assert/strict';
import {MessagingDriver, effectiveReceiveBudget, type MessagingClient, type ServiceClient} from '../src/messaging/index.ts';

const local = {perDevice: 6, perAccount: 4, windowMs: 60_000};
test('service settings cannot relax local limits or change time units', () => {
  assert.deepEqual(effectiveReceiveBudget(local, {perDevice: 900, perAccount: 800}), local);
  assert.deepEqual(effectiveReceiveBudget(local, {perDevice: 5, perAccount: 2}), {...local, perAccount: 2, perDevice: 5});
  for (const n of [0, -1, NaN, 1.5, 6, Infinity]) {
    assert.throws(() => effectiveReceiveBudget(local, {perDevice: 6, perAccount: n}));
  }
  assert.throws(() => effectiveReceiveBudget({...local, windowMs: 1000}, local));
});

test('each pump refreshes limits without resetting the durable window', async () => {
  const state = new Map<string, string>();
  const from = {accountId: new Uint8Array(16), deviceId: new Uint8Array(16)};
  let cap = 4, now = 10, acknowledged = 0, available = 3, reads = 0;
  const api = {
    receiveLimits: async () => ({perDevice: 6, perAccount: cap}),
    // A full page while the service holds that many: the driver stops at a short one.
    queue: async (_after = 0, limit = 200) => {
      reads++;
      const count = Math.max(0, Math.min(limit, available - acknowledged));
      return Array.from({length: count}, (_, index) => ({from, reference: acknowledged + index + 1}));
    },
    acknowledge: async () => { acknowledged++; now++; },
    acceptances: async () => [],
  };
  const client = {receiveDetached: async () => ({generation: 1, actions: []})};
  const driver = new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, from, {
    receiveBudget: local, useServiceReceiveLimits: true, now: () => now, roots: [],
    load: async name => state.get(name), save: async (name, value) => { state.set(name, value); },
    onMessage: async () => {}, saveGeneration: async () => {},
  });
  assert.equal(await driver.pump(), 3);
  available = 4;
  cap = 1;
  await assert.rejects(driver.pump(), {retryAt: 60012});
  assert.equal(acknowledged, 3);
  cap = 0;
  const before = reads;
  await assert.rejects(driver.pump(), RangeError);
  assert.equal(reads, before);
  cap = 4;
  assert.equal(await driver.pump(), 1);
  assert.equal(acknowledged, 4);
});

test('a 1.0.1 host uses durable local limits without calling new service methods', async () => {
  const store = new Map<string, string>();
  const from = (account: number) => ({accountId: new Uint8Array(16).fill(account), deviceId: new Uint8Array(16)});
  let now = 500;
  const pending = Array.from({length: 15}, (_, i) => ({reference: i, from: from(i < 9 ? 1 : 2)}));
  const ack = new Set<number>();
  const api = {
    queue: async () => pending.filter(item => !ack.has(item.reference)),
    acknowledge: async (ref: number) => { ack.add(ref); },
    acceptances: async () => [],
  };
  const client = {receiveDetached: async () => ({generation: 1, actions: []})};
  const restart = () => new MessagingDriver(client as unknown as MessagingClient, api as unknown as ServiceClient, from(0), {
    now: () => now, roots: [], knows: async () => true,
    load: async name => store.get(name), save: async (name, value) => { store.set(name, value); },
    onMessage: async () => {}, saveGeneration: async () => {},
  });
  await assert.rejects(restart().pump(), {retryAt: 60_500});
  assert.equal(ack.size, 12);
  assert.equal(ack.has(8), false);
  await assert.rejects(restart().pump(), {retryAt: 60_500});
  assert.equal(ack.size, 12);
  now += 60_000;
  assert.equal(await restart().pump(), 3);
  assert.equal(ack.size, pending.length);
});
