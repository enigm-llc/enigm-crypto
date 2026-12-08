import {
  emptyKeyTransparencyStateHash,
  keyTransparencyEventHash,
  keyTransparencyLogEntry,
  keyTransparencyLogEntryFromPayload,
  keyTransparencyStateNodeHash,
  rfc6962ConsistencyProof,
  rfc6962InclusionProof,
  rfc6962Root,
  signC2spCheckpoint,
} from "../../src/index.ts";
import { sha256 } from "@noble/hashes/sha2.js";
import { c2spCheckpointText, encodeC2spWitnessTimestamp } from "../../src/protocols/transparency-log.ts";
import { ed25519 } from "@noble/curves/ed25519.js";

import type { EnigmTransparencyProof } from "../../src/sdk/index.ts";

const base64 = (value: Uint8Array): string =>
  Buffer.from(value).toString("base64");
const bindingSecretKey = new Uint8Array(32).fill(11);
const bindingDomain = "enigm-key-transparency-binding-v2";

export type ProofSubject = {
  accountId: string;
  deviceId: string;
  identityKey: Uint8Array;
};
export const buildProof = (
  treeSize: 1 | 2 = 1,
  anchorByte = 7,
  subject?: ProofSubject,
  currentStateEventPayload?: Uint8Array
): {
  expectedAccountId: string;
  expectedDeviceId: string;
  identityKeyId: string;
  proof: EnigmTransparencyProof;
  consistencyFromOne: string[];
} => {
  const identityKey = subject?.identityKey ?? new Uint8Array(32).fill(9);
  const identityCommitment = sha256(
    new Uint8Array([
      ...Buffer.from("enigm-key-transparency-identity-v2\0", "utf8"),
      ...identityKey,
    ])
  );
  const event = {
    version: 1 as const,
    sequence: 1,
    previousHash: new Uint8Array(32),
    accountCommitment: new Uint8Array(32).fill(1),
    deviceCommitment: new Uint8Array(32).fill(2),
    identityKeyId: identityCommitment,
    action: "ACTIVATE" as const,
    occurredAt: 1_100,
  };
  const empty = emptyKeyTransparencyStateHash();
  const eventPayload = keyTransparencyEventHash(event);
  const activationStateRoot = keyTransparencyStateNodeHash(
    identityCommitment,
    eventPayload,
    "ACTIVATE",
    empty,
    empty
  );
  const stateEventPayload =
    treeSize === 2 && currentStateEventPayload
      ? currentStateEventPayload
      : eventPayload;
  const stateRoot = keyTransparencyStateNodeHash(
    identityCommitment,
    stateEventPayload,
    "ACTIVATE",
    empty,
    empty
  );
  const entry = keyTransparencyLogEntry(event, activationStateRoot);
  const anchorPayload = currentStateEventPayload ?? new Uint8Array(32).fill(anchorByte);
  const anchorEntry = keyTransparencyLogEntryFromPayload(
    anchorPayload,
    stateRoot
  );
  const entries = treeSize === 1 ? [entry] : [entry, anchorEntry];
  const rootHash = rfc6962Root(entries);
  const signedCheckpoint = signC2spCheckpoint(
    { origin: "keys.localhost/v1", size: treeSize, rootHash },
    {
      name: "keys.localhost/v1",
      publicKey: Buffer.from(
        "Zr5+Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo=",
        "base64"
      ),
      secretKey: new Uint8Array(32).fill(11),
    }
  );
  const logFields = {
    sequence: 1,
    leafIndex: 0,
    eventCommitment: base64(entry),
    eventPayloadCommitment: base64(eventPayload),
    stateRoot: base64(activationStateRoot),
    treeSize,
    rootHash: base64(rootHash),
    inclusionProof: rfc6962InclusionProof(entries, 0).map(base64),
    signedCheckpoint,
    witnessCosignatures: [],
  };
  const stateAnchor =
    treeSize === 1
      ? logFields
      : {
          sequence: 2,
          leafIndex: 1,
          eventCommitment: base64(anchorEntry),
          eventPayloadCommitment: base64(anchorPayload),
          stateRoot: base64(stateRoot),
          treeSize,
          rootHash: base64(rootHash),
          inclusionProof: rfc6962InclusionProof(entries, 1).map(base64),
          signedCheckpoint,
          witnessCosignatures: [],
        };
  const expectedAccountId = subject?.accountId ?? "user-a";
  const expectedDeviceId = subject?.deviceId ?? "device-a-00000001";
  const identityKeyId = base64(identityKey);
  const accountCommitment = base64(event.accountCommitment);
  const deviceCommitment = base64(event.deviceCommitment);
  const bindingSignature = base64(
    ed25519.sign(
      new TextEncoder().encode(
        JSON.stringify([
          bindingDomain,
          expectedAccountId,
          expectedDeviceId,
          identityKeyId,
          accountCommitment,
          deviceCommitment,
        ])
      ),
      bindingSecretKey
    )
  );
  return {
    expectedAccountId,
    expectedDeviceId,
    identityKeyId,
    consistencyFromOne: rfc6962ConsistencyProof(entries, 1).map(base64),
    proof: {
      ...logFields,
      bindingSignature,
      event: {
        sequence: 1,
        previousEventHash: base64(event.previousHash),
        accountCommitment: base64(event.accountCommitment),
        deviceCommitment: base64(event.deviceCommitment),
        identityKeyCommitment: base64(identityCommitment),
        action: "ACTIVATE",
        occurredAt: new Date(event.occurredAt).toISOString(),
      },
      stateAnchor,
      stateMembership: {
        identityKeyCommitment: base64(identityCommitment),
        eventPayloadCommitment: base64(stateEventPayload),
        action: "ACTIVATE",
        leftHash: base64(empty),
        rightHash: base64(empty),
        path: [],
      },
    },
  };
};

/** Fixed clock for witness freshness in tests (the cosignature timestamp below, in ms). */
export const WITNESS_NOW_MS = 1_800_000_000_000;
/** Adds one fresh witness cosignature to a proof and returns that witness's configuration. */
export const witnessed = (fixture: ReturnType<typeof buildProof>) => {
  const secret = new Uint8Array(32).fill(12);
  const publicKey = ed25519.getPublicKey(secret);
  const name = "witness.test/v1";
  const timestamp = WITNESS_NOW_MS / 1000;
  const checkpoint = {
    origin: "keys.localhost/v1",
    size: fixture.proof.treeSize,
    rootHash: new Uint8Array(Buffer.from(fixture.proof.rootHash, "base64")),
  };
  const keyId = sha256(
    new Uint8Array([...Buffer.from(name, "utf8"), 10, 4, ...publicKey])
  ).slice(0, 4);
  const signature = ed25519.sign(
    new TextEncoder().encode(
      `cosignature/v1\ntime ${timestamp}\n${c2spCheckpointText(checkpoint)}`
    ),
    secret
  );
  const line = `— ${name} ${base64(
    new Uint8Array([...keyId, ...encodeC2spWitnessTimestamp(timestamp), ...signature])
  )}\n`;
  fixture.proof.witnessCosignatures = [line];
  fixture.proof.stateAnchor.witnessCosignatures = [line];
  return { name, publicKey: base64(publicKey) };
};
