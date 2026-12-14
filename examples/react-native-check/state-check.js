// The device state handling of the native core and the driver, on the device: the driver
// anchors each checkpoint in the core, a deleted message still reports a newer device list of
// its sender, sending to that account waits for the proved list (also after the store is
// reopened), remaining packets go only to verified devices, and a removal can be repeated.
const {MessagingClient, MessagingDriver, nativeBridge} = require('@enigm/crypto/messaging');
import {createService, createUser, utf8} from './harness';

const same = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);

async function refused(promise, what) {
  try {
    await promise;
  } catch (error) {
    if (error && error.status === 'state') return;
    throw error;
  }
  throw new Error(`${what} was not refused`);
}

function driverFor(user, service, now) {
  const api = {
    policy: async () => service.signed,
    checkpoint: async () => ({note: await service.checkpoint(), size: service.size}),
    consistency: fromSize => service.consistency(fromSize),
  };
  const host = {
    now: () => now, roots: service.roots, saveGeneration: async () => {},
    load: async () => undefined, save: async () => {}, receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50}, onMessage: async () => {},
  };
  return new MessagingDriver(user.client, api, user.peer, host);
}

async function refreshed(user, service, now) {
  const driver = driverFor(user, service, now);
  await driver.refresh();
  const state = await user.client.state();
  if (state.checkpointSize !== service.size) throw new Error(`checkpoint ${state.checkpointSize}, log ${service.size}`);
  await driver.refresh();
  if ((await user.client.state()).generation !== state.generation) throw new Error('a refresh with nothing new wrote');
}

export async function stateCheck(directory) {
  const now = Date.now();
  const started = now;
  const service = await createService(now);
  const run = `state-${now}`;
  const alice = await createUser(service, directory, run, 1, now);
  const bob = await createUser(service, directory, run, 2, now);
  for (const user of [alice, bob]) await refreshed(user, service, now);

  await alice.client.acceptList(bob.accountId, bob.entries, await service.proof(bob.accountId));
  await alice.client.acceptKeys(bob.peer, {setupKey: bob.created.setupKey, receiveKey: bob.created.receiveKey}, now);
  await bob.client.acceptList(alice.accountId, alice.entries, await service.proof(alice.accountId));
  await bob.client.acceptKeys(alice.peer, {setupKey: alice.created.setupKey, receiveKey: alice.created.receiveKey}, now);
  const conversation = new Uint8Array(16).fill(0xc0);
  await alice.client.prepareSession(bob.peer, now);
  const first = await alice.client.send(conversation, [bob.accountId], {contentType: 1, sentAt: now, body: utf8('1')}, now);
  await bob.client.receive({from: alice.peer, conversationId: conversation, messageId: first.messageId, contentHash: first.contentHash, packet: first.packets[0].packet, knownAccount: true}, now);
  await alice.client.accepted(bob.peer, 0);

  // Alice links a tablet, and the log records her new list.
  const {client: tablet, joined} = await MessagingClient.join(nativeBridge(), {...alice.options, path: `${directory}/check-${run}-tablet.db`, deviceSecret: new Uint8Array(32).fill(10)}, now);
  await tablet.usePolicy(service.signed, service.roots, now);
  const tabletPeer = {accountId: alice.accountId, deviceId: joined.deviceId};
  const code = await tablet.linkCode(now);
  const offer = await alice.client.linkOffer(code, joined.identityPublicKey, joined.setupKey, now);
  const accepted = await tablet.linkAccept(alice.peer, offer.packet, alice.entries, alice.created.setupKey, now);
  const digits = await alice.client.linkDigits(tabletPeer, accepted.packet, code, joined.identityPublicKey, offer.transcript, now);
  if (digits !== accepted.digits) throw new Error('linking digits differ');
  const finished = await alice.client.linkFinish(tabletPeer, joined.identityPublicKey, now);
  alice.entries.push(finished.entry);
  await service.record(alice.accountId, alice.entries);

  // Her next message is deleted before Bob fetches it. Its packet still says her list moved on:
  // Bob asks for the list and sends to none of her devices until he holds it with a proof.
  const second = await alice.client.send(conversation, [bob.accountId], {contentType: 1, sentAt: now, body: utf8('2')}, now);
  const deleted = await bob.client.receiveDeleted(alice.peer, second.contentHash, second.packets.find(item => same(item.to.deviceId, bob.peer.deviceId)).packet, now);
  if (!deleted.actions.some(action => action.kind === 'fetch-list' && same(action.accountId, alice.accountId))) throw new Error('no list fetch was asked for');
  await refused(bob.client.recipients([alice.accountId]), 'sending before the list was proved');

  // The store remembers it across a restart.
  await bob.client.lock();
  bob.client = (await MessagingClient.open(nativeBridge(), bob.options, bob.created.deviceId)).client;
  await refused(bob.client.recipients([alice.accountId]), 'sending after a restart, before the list was proved');
  await refreshed(bob, service, now);
  await bob.client.acceptList(alice.accountId, alice.entries, await service.proof(alice.accountId));
  const recipients = await bob.client.recipients([alice.accountId]);
  if (recipients.length !== 2) throw new Error(`${recipients.length} devices of Alice after the proof`);

  // Remaining packets go only to devices of a verified list.
  const stranger = {accountId: bob.accountId, deviceId: new Uint8Array(16).fill(0x44)};
  await refused(alice.client.sendRemaining(conversation, second.messageId, [bob.peer, stranger]), 'a remaining packet to an unlisted device');

  // A removal that is repeated (after a crash, say) publishes the same entry again.
  const removed = await alice.client.removeDevice(joined.deviceId, now);
  const again = await alice.client.removeDevice(joined.deviceId, now + 1);
  if (!same(removed.entry.encoded, again.entry.encoded) || !same(removed.entry.signature, again.entry.signature)) throw new Error('a repeated removal made another entry');

  for (const client of [alice.client, bob.client, tablet]) await client.lock();
  return `state checks passed, total ${Date.now() - started} ms`;
}
