// Runs the EC-PQAI core through the native module: a service made of library calls, two
// accounts in two stores, a message from one to the other, and a reopened store.
const {MessagingClient, nativeBridge} = require('@enigm/crypto/messaging');
import {createService, createUser, fromUtf8, utf8} from './harness';

export async function check(directory) {
  const now = Date.now();
  const started = now;
  const service = await createService(now);
  const run = `${now}`;
  const alice = await createUser(service, directory, run, 1, now);
  const bob = await createUser(service, directory, run, 2, now);
  const note = await service.checkpoint();
  for (const user of [alice, bob]) {
    await user.client.usePolicy(service.signed, service.roots, now);
    await user.client.useCheckpoint(note, [], now);
  }
  await alice.client.acceptList(bob.accountId, bob.entries, await service.proof(bob.accountId));
  await alice.client.acceptKeys(bob.peer, {setupKey: bob.created.setupKey, receiveKey: bob.created.receiveKey}, now);
  await bob.client.acceptList(alice.accountId, alice.entries);
  await bob.client.acceptKeys(alice.peer, {receiveKey: alice.created.receiveKey}, now);

  const conversation = new Uint8Array(16).fill(0xc0);
  const setupStarted = Date.now();
  await alice.client.prepareSession(bob.peer, now);
  const setupMs = Date.now() - setupStarted;
  const body = 'from one store to the other, on this device';
  const sendStarted = Date.now();
  const sent = await alice.client.send(conversation, [bob.accountId], {contentType: 1, sentAt: now, body: utf8(body)}, now);
  const sendMs = Date.now() - sendStarted;
  await bob.client.receive({from: alice.peer, conversationId: conversation, messageId: sent.messageId, contentHash: sent.contentHash, packet: sent.packets[0].packet, knownAccount: true}, now);
  const content = await bob.client.read(sent.object, conversation, sent.messageId, alice.peer);
  if (fromUtf8(content.body) !== body) throw new Error('content differs');

  // A wrong storage key is refused; the right one reopens the store.
  await bob.client.lock();
  let refused = false;
  try {
    await MessagingClient.open(nativeBridge(), {...bob.options, storageKey: new Uint8Array(32).fill(8)}, bob.created.deviceId);
  } catch (error) {
    refused = true;
  }
  if (!refused) throw new Error('a wrong storage key was accepted');
  await MessagingClient.open(nativeBridge(), bob.options, bob.created.deviceId);
  return `setup ${setupMs} ms, send ${sendMs} ms, total ${Date.now() - started} ms`;
}
