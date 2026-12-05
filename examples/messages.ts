import { randomFillSync } from 'node:crypto';
import {
  encodeBase64, encodePublicKemBundle, equal, generateIdentity, generateKemBundle,
  publicKemBundle, utf8, wipe,
} from '@enigm/crypto';
import {
  createEnigmDeviceClient, createEnigmMessageClient, createEnigmSessionClient,
  createEnigmTransparencyVerifier,
} from '@enigm/crypto/sdk';
import { createDemoStore } from './demo-storage.js';
import { createDemoTransparencyAuthority } from './demo-transparency.js';

const randomSource = (length: number): Uint8Array => randomFillSync(new Uint8Array(length));
const expiry = Date.now() + 60_000;
const alice = generateIdentity(randomSource);
const bob = generateIdentity(randomSource);
const material = {
  alice: { identity: alice, bundles: [{ bundle: generateKemBundle(alice, expiry, randomSource), lastResort: true }] },
  bob: { identity: bob, bundles: [{ bundle: generateKemBundle(bob, expiry, randomSource), lastResort: false }] },
};
const consumed = new Set<string>();
const sessionClaims = new Map<string, string>();
const device = createEnigmDeviceClient({
  randomSource,
  store: {
    load: accountId => {
      if (accountId !== 'alice' && accountId !== 'bob') return Promise.reject(new Error('Unknown demo account'));
      // Production storage must provide independently owned private byte buffers.
      return Promise.resolve(structuredClone(material[accountId]));
    },
    consume: (accountId, keyId) => {
      const key = `${accountId}:${keyId}`;
      if (consumed.has(key)) return Promise.reject(new Error('One-time key already consumed'));
      consumed.add(key);
      return Promise.resolve();
    },
    reserveForSession: (accountId, keyId, claimId) => {
      const key = `${accountId}:${keyId}`;
      const existing = sessionClaims.get(key);
      if (existing !== undefined && existing !== claimId) {
        return Promise.reject(new Error('One-time key already claimed by another session'));
      }
      if (existing === undefined) sessionClaims.set(key, claimId);
      return Promise.resolve();
    },
    consumeForSession: (accountId, keyId, claimId) => {
      const key = `${accountId}:${keyId}`;
      const existing = sessionClaims.get(key);
      if (existing !== undefined && existing !== claimId) {
        return Promise.reject(new Error('One-time key already claimed by another session'));
      }
      if (existing === undefined) sessionClaims.set(key, claimId);
      consumed.add(key);
      return Promise.resolve();
    },
  },
});
const sessions = createEnigmSessionClient({ store: createDemoStore(), randomSource });

// Simulated log authority and witness (examples/demo-transparency.ts), not a production trust
// bootstrap: real proofs come from the transparency service over authenticated host adapters.
// The message client refuses to start a session with Bob until his proof verifies with fresh
// witness quorum, so a directory cannot substitute Bob's identity or prekey bundle.
const authority = createDemoTransparencyAuthority(randomSource);
const logPublicKey = authority.logPublicKey;
const senderBinding = authority.bind('alice', 'alice-device', alice.keyId);
const transparency = createEnigmTransparencyVerifier({
  store: createDemoStore(), logPublicKey, origin: authority.origin,
  witnesses: authority.witnesses, quorum: 1,
  fetchConsistencyProof: () => Promise.reject(new Error('This demo log never grows.')),
});
const messages = createEnigmMessageClient({ device, sessions, randomSource, logPublicKey, transparency });
const target = {
  userId: 'bob', deviceId: 'bob-device',
  encodedIdentity: await device.publicIdentityEncoded('bob'),
  encodedBundle: encodeBase64(encodePublicKemBundle(publicKemBundle(material.bob.bundles[0]!.bundle))),
  identityKeyId: encodeBase64(bob.keyId),
  transparencyProof: authority.prove('bob', 'bob-device', bob.keyId),
};
const roundTrip = async (messageId: string): Promise<void> => {
  const plaintext = utf8('Authenticated SDK message 😀');
  let opened: Uint8Array | undefined;
  try {
    const encrypted = await messages.encryptMessage({
      accountId: 'alice', conversationId: 'demo', messageId, senderDeviceId: 'alice-device',
      senderBinding, plaintext, targets: [target],
    });
    opened = await messages.decryptMessage({
      accountId: 'bob', conversationId: 'demo', messageId, currentDeviceId: 'bob-device',
      expectedSenderUserId: 'alice', encrypted,
    });
    if (!equal(plaintext, opened)) throw new Error('Message round trip failed');
  } finally {
    wipe(plaintext);
    if (opened) wipe(opened);
  }
};
try {
  await roundTrip('bootstrap');
  await roundTrip('established');
  if (consumed.size !== 1) throw new Error('Unexpected prekey lifecycle');
  console.log('Message SDK bootstrap and established-session round trips verified.');
} finally {
  authority.wipe();
  for (const state of Object.values(material)) {
    wipe(state.identity.ed25519SecretKey, state.identity.mlDsaSeed);
    for (const item of state.bundles) wipe(item.bundle.x25519SecretKey, item.bundle.mlKemSeed);
  }
  await sessions.delete('alice');
  await sessions.delete('bob');
}
