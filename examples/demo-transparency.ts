// DEMO ONLY: an in-process key-transparency log and witness that issue the proofs the message
// SDK requires before it seals a new session. A real deployment obtains these proofs from its
// transparency service over an authenticated channel, with independently operated witnesses;
// never generate them on the client, and never ship this file's keys or trust model.
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  c2spCheckpointText, concat, emptyKeyTransparencyStateHash, encodeBase64, encodeC2spWitnessTimestamp,
  keyTransparencyEventHash, keyTransparencyLogEntry, keyTransparencyStateNodeHash, rfc6962InclusionProof,
  rfc6962Root, signC2spCheckpoint, utf8,
} from '@enigm/crypto';
import type { EnigmTransparencyProof } from '@enigm/crypto/sdk';

export const createDemoTransparencyAuthority = (randomSource: (length: number) => Uint8Array) => {
  const origin = 'keys.example.test/v1';
  const logSecret = randomSource(32);
  const witnessSecret = randomSource(32);
  const witnessName = 'witness.example.test/v1';
  const witnessPublicKey = ed25519.getPublicKey(witnessSecret);
  const logPublicKey = encodeBase64(ed25519.getPublicKey(logSecret));

  const sign = (accountId: string, deviceId: string, identityKeyId: Uint8Array,
    accountCommitment: Uint8Array, deviceCommitment: Uint8Array) => ({
    identityKeyId: encodeBase64(identityKeyId),
    accountCommitment: encodeBase64(accountCommitment),
    deviceCommitment: encodeBase64(deviceCommitment),
    bindingSignature: encodeBase64(ed25519.sign(utf8(JSON.stringify([
      'enigm-key-transparency-binding-v2', accountId, deviceId, encodeBase64(identityKeyId),
      encodeBase64(accountCommitment), encodeBase64(deviceCommitment),
    ])), logSecret)),
  });

  /** Log-signed binding of an identity key to an account and device (the sender's own binding). */
  const bind = (accountId: string, deviceId: string, identityKeyId: Uint8Array) =>
    sign(accountId, deviceId, identityKeyId, randomSource(32), randomSource(32));

  /** A one-entry log proving `identityKeyId` ACTIVE for the account/device, freshly cosigned. */
  const prove = (accountId: string, deviceId: string, identityKeyId: Uint8Array): EnigmTransparencyProof => {
    const accountCommitment = randomSource(32);
    const deviceCommitment = randomSource(32);
    const binding = sign(accountId, deviceId, identityKeyId, accountCommitment, deviceCommitment);
    const identityCommitment = sha256(concat(utf8('enigm-key-transparency-identity-v2\0'), identityKeyId));
    const event = {
      version: 1 as const, sequence: 1, previousHash: new Uint8Array(32),
      accountCommitment, deviceCommitment,
      identityKeyId: identityCommitment, action: 'ACTIVATE' as const, occurredAt: Date.now(),
    };
    const empty = emptyKeyTransparencyStateHash();
    const eventHash = keyTransparencyEventHash(event);
    const stateRoot = keyTransparencyStateNodeHash(identityCommitment, eventHash, 'ACTIVATE', empty, empty);
    const entry = keyTransparencyLogEntry(event, stateRoot);
    const rootHash = rfc6962Root([entry]);
    const checkpoint = { origin, size: 1, rootHash };
    const signedCheckpoint = signC2spCheckpoint(checkpoint, {
      name: origin, publicKey: ed25519.getPublicKey(logSecret), secretKey: logSecret,
    });
    const timestamp = Math.floor(Date.now() / 1000);
    const witnessKeyId = sha256(concat(utf8(witnessName), Uint8Array.of(10, 4), witnessPublicKey)).slice(0, 4);
    const cosignature = ed25519.sign(utf8(`cosignature/v1\ntime ${timestamp}\n${c2spCheckpointText(checkpoint)}`), witnessSecret);
    const witnessLine = `— ${witnessName} ${encodeBase64(concat(witnessKeyId, encodeC2spWitnessTimestamp(timestamp), cosignature))}\n`;
    const log = {
      sequence: 1, leafIndex: 0, eventCommitment: encodeBase64(entry),
      eventPayloadCommitment: encodeBase64(eventHash), stateRoot: encodeBase64(stateRoot),
      treeSize: 1, rootHash: encodeBase64(rootHash), inclusionProof: rfc6962InclusionProof([entry], 0).map(encodeBase64),
      signedCheckpoint, witnessCosignatures: [witnessLine],
    };
    return {
      ...log,
      bindingSignature: binding.bindingSignature,
      event: {
        sequence: 1, previousEventHash: encodeBase64(event.previousHash),
        accountCommitment: binding.accountCommitment, deviceCommitment: binding.deviceCommitment,
        identityKeyCommitment: encodeBase64(identityCommitment), action: 'ACTIVATE',
        occurredAt: new Date(event.occurredAt).toISOString(),
      },
      stateAnchor: log,
      stateMembership: {
        identityKeyCommitment: encodeBase64(identityCommitment), eventPayloadCommitment: encodeBase64(eventHash),
        action: 'ACTIVATE',
        leftHash: encodeBase64(empty), rightHash: encodeBase64(empty), path: [],
      },
    };
  };

  return {
    origin,
    logPublicKey,
    witnesses: [{ name: witnessName, publicKey: encodeBase64(witnessPublicKey) }],
    bind,
    prove,
    wipe: () => { logSecret.fill(0); witnessSecret.fill(0); },
  };
};
