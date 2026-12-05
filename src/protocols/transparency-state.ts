import { sha256 } from "../core/primitives.js";
import { assertLength, equal, frame, utf8 } from "../core/bytes.js";
import {
  keyTransparencyEventHash,
  type KeyTransparencyAction,
  type KeyTransparencyEvent,
} from "./transparency.js";

const ENTRY_DOMAIN = utf8("enigm-key-transparency-entry-v2");
const STATE_EMPTY_DOMAIN = utf8("enigm-key-transparency-state-empty-v2");
const STATE_NODE_DOMAIN = utf8("enigm-key-transparency-state-node-v3");
const EMPTY_STATE_HASH = sha256(STATE_EMPTY_DOMAIN);
const MAX_STATE_PROOF_STEPS = 256;

export type KeyTransparencyStateProofStep = {
  side: "LEFT" | "RIGHT";
  parentIdentityKeyId: Uint8Array;
  parentEventHash: Uint8Array;
  parentAction: KeyTransparencyAction;
  siblingHash: Uint8Array;
};

export type KeyTransparencyStateMembershipProof = {
  identityKeyId: Uint8Array;
  eventHash: Uint8Array;
  action: KeyTransparencyAction;
  leftHash: Uint8Array;
  rightHash: Uint8Array;
  path: readonly KeyTransparencyStateProofStep[];
};

const actionByte = (action: KeyTransparencyAction): Uint8Array => {
  if (action === "ACTIVATE") return new Uint8Array([1]);
  if (action === "REVOKE") return new Uint8Array([2]);
  throw new Error("Unsupported key transparency action.");
};

const compareIdentityKeyIds = (left: Uint8Array, right: Uint8Array): number => {
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return left[index]! < right[index]! ? -1 : 1;
  }
  return 0;
};

export const emptyKeyTransparencyStateHash = (): Uint8Array =>
  new Uint8Array(EMPTY_STATE_HASH);

export const keyTransparencyStateNodeHash = (
  identityKeyId: Uint8Array,
  eventHash: Uint8Array,
  action: KeyTransparencyAction,
  leftHash: Uint8Array,
  rightHash: Uint8Array,
): Uint8Array => {
  assertLength(identityKeyId, 32, "Identity key identifier");
  assertLength(eventHash, 32, "Key transparency event hash");
  assertLength(leftHash, 32, "Left state hash");
  assertLength(rightHash, 32, "Right state hash");
  return sha256(
    frame(
      STATE_NODE_DOMAIN,
      identityKeyId,
      eventHash,
      actionByte(action),
      leftHash,
      rightHash,
    ),
  );
};

export const keyTransparencyLogEntry = (
  event: KeyTransparencyEvent,
  stateRoot: Uint8Array,
): Uint8Array =>
  keyTransparencyLogEntryFromPayload(
    keyTransparencyEventHash(event),
    stateRoot,
  );

export const keyTransparencyLogEntryFromPayload = (
  eventPayloadHash: Uint8Array,
  stateRoot: Uint8Array,
): Uint8Array => {
  assertLength(eventPayloadHash, 32, "Key transparency event payload hash");
  assertLength(stateRoot, 32, "Key transparency state root");
  return sha256(frame(ENTRY_DOMAIN, eventPayloadHash, stateRoot));
};

export const verifyKeyTransparencyStateMembership = (
  rootHash: Uint8Array,
  proof: KeyTransparencyStateMembershipProof,
): boolean => {
  try {
    assertLength(rootHash, 32, "Key transparency state root");
    assertLength(proof.identityKeyId, 32, "Identity key identifier");
    assertLength(proof.eventHash, 32, "Key transparency event hash");
    if (proof.path.length > MAX_STATE_PROOF_STEPS) return false;
    let current = keyTransparencyStateNodeHash(
      proof.identityKeyId,
      proof.eventHash,
      proof.action,
      proof.leftHash,
      proof.rightHash,
    );
    for (const step of proof.path) {
      assertLength(
        step.parentIdentityKeyId,
        32,
        "Parent identity key identifier",
      );
      assertLength(
        step.parentEventHash,
        32,
        "Parent key transparency event hash",
      );
      assertLength(step.siblingHash, 32, "State proof sibling hash");
      const order = compareIdentityKeyIds(
        proof.identityKeyId,
        step.parentIdentityKeyId,
      );
      if (step.side === "LEFT") {
        if (order >= 0) return false;
        current = keyTransparencyStateNodeHash(
          step.parentIdentityKeyId,
          step.parentEventHash,
          step.parentAction,
          current,
          step.siblingHash,
        );
      } else if (step.side === "RIGHT") {
        if (order <= 0) return false;
        current = keyTransparencyStateNodeHash(
          step.parentIdentityKeyId,
          step.parentEventHash,
          step.parentAction,
          step.siblingHash,
          current,
        );
      } else {
        return false;
      }
    }
    return equal(current, rootHash);
  } catch {
    return false;
  }
};
