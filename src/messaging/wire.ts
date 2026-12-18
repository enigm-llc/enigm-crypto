/**
 * The byte format of calls into the core: lists of byte strings, each preceded
 * by its length as a 32-bit big-endian integer. Numbers are eight bytes,
 * big-endian; a flag is one byte.
 */

import {decodeUtf8, encodeUtf8} from '../core/utf8.js';

export type Bytes = Uint8Array;

const EMPTY = new Uint8Array(0);

export function frame(parts: readonly Bytes[]): Bytes {
  let length = 0;
  for (const part of parts) length += 4 + part.length;
  const out = new Uint8Array(length);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length);
    out.set(part, offset + 4);
    offset += 4 + part.length;
  }
  return out;
}

export function unframe(data: Bytes): Bytes[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const parts: Bytes[] = [];
  let offset = 0;
  while (offset < data.length) {
    if (data.length - offset < 4) throw new RangeError('truncated frame');
    const length = view.getUint32(offset);
    offset += 4;
    if (data.length - offset < length) throw new RangeError('truncated frame');
    parts.push(data.subarray(offset, offset + length));
    offset += length;
  }
  return parts;
}

/** A non-negative integer below 2^53 as eight big-endian bytes. */
export function number(value: number): Bytes {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('not a non-negative safe integer');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

export function toNumber(bytes: Bytes): number {
  if (bytes.length !== 8) throw new RangeError('a number is eight bytes');
  const value = new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('number out of range');
  return Number(value);
}

export function flag(value: boolean): Bytes {
  return Uint8Array.of(value ? 1 : 0);
}

export function toFlag(bytes: Bytes): boolean {
  if (bytes.length !== 1 || bytes[0]! > 1) throw new RangeError('a flag is one byte, 0 or 1');
  return bytes[0] === 1;
}

/** An absent value is an empty field. */
export function optional(bytes: Bytes): Bytes | undefined {
  return bytes.length === 0 ? undefined : bytes;
}

export function orEmpty(bytes: Bytes | undefined): Bytes {
  return bytes ?? EMPTY;
}

/** Splits a field that holds fixed-size items one after another. */
export function chunks(bytes: Bytes, size: number): Bytes[] {
  if (bytes.length % size !== 0) throw new RangeError('length is not a multiple of the item size');
  const out: Bytes[] = [];
  for (let offset = 0; offset < bytes.length; offset += size) out.push(bytes.subarray(offset, offset + size));
  return out;
}

export function concat(parts: readonly Bytes[]): Bytes {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

// React Native's engine cannot decode text, so the library's own strict UTF-8 is used.
export function utf8(text: string): Bytes {
  return encodeUtf8(text);
}

export function fromUtf8(bytes: Bytes): string {
  return decodeUtf8(bytes);
}

/** Operation numbers of the core. */
export const Op = {
  identityKeyId: 1,
  verifySignature: 2,
  verificationCode: 3,
  policyAccept: 4,
  checkpointVerify: 5,
  deviceListVerify: 6,
  identityPublicKey: 7,
  sign: 8,
  setupKeyCreate: 9,
  envelopeSeal: 10,
  envelopeSender: 11,
  envelopeOpen: 12,
  logHashes: 20,
  logLeaf: 21,
  logTreeRoot: 22,
  logInclusionProof: 23,
  logConsistencyProof: 24,
  logMapRoot: 25,
  logMapProof: 26,
  logSignCheckpoint: 27,
  logWitnessAnswer: 28,
  accountProofVerify: 29,
  rootPublicKey: 30,
  rootSignPolicy: 31,
  policyEncode: 32,
  policyAssemble: 33,
  publishedKeyVerify: 34,
  objectInspect: 35,
  logNodeHash: 36,
  logMapNode: 37,
  membershipInspect: 38,
  create: 100,
  join: 101,
  open: 102,
  close: 103,
  state: 104,
  maintenance: 110,
  acceptPolicy: 111,
  acceptCheckpoint: 112,
  acceptList: 113,
  acceptKeys: 114,
  recipients: 115,
  prepareSession: 116,
  send: 117,
  sendRemaining: 118,
  accepted: 119,
  receive: 120,
  receiveDetached: 121,
  retry: 122,
  read: 123,
  readHistory: 124,
  lateCapsule: 125,
  forget: 126,
  receiveDeleted: 127,
  waitingSessions: 128,
  retryDetached: 129,
  linkCode: 130,
  linkOffer: 131,
  linkAccept: 132,
  linkDigits: 133,
  linkFinish: 134,
  removeDevice: 135,
  rotateHistory: 140,
  confirmHistory: 141,
  verification: 142,
  verifyScanned: 143,
  setVerified: 144,
  isVerified: 145,
  exportVerified: 146,
  importVerified: 147,
  alerted: 150,
  clearAlert: 151,
  recoverFromRestore: 152,
  checkOwnAccount: 153,
  askForSession: 154,
  emptyAccount: 155,
  accountEmptied: 156,
  proveDevice: 157,
  fileEncrypt: 160,
  fileDecrypt: 161,
  membershipSign: 170,
  membershipAccept: 171,
  membership: 172,
  membershipObserve: 173,
  membershipForget: 174,
} as const;
