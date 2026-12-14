import {equal} from '../core/bytes.js';
import {encodeUtf8} from '../core/utf8.js';
import {sha256} from '@noble/hashes/sha2.js';
import {type Bytes, frame} from './wire.js';

/** Root keys compiled into a client, and how many must sign a policy (section 13.3). */
export const ROOT_KEYS = 5;
export const ROOT_SIGNATURES = 3;

const LABEL = encodeUtf8('EC-PQAI v1 root set');

/**
 * Names the set of root keys compiled into an application: the first 16 bytes of
 * SHA-256 over the label and the five keys, each with its length. Every installation of a
 * build gives the same value, so it tells the service which policy that build accepts and
 * nothing about the user. It is not a credential: a client still verifies what it receives.
 */
export function rootSetId(roots: readonly Bytes[]): Bytes {
  if (roots.length !== ROOT_KEYS || roots.some(root => root.length === 0)) {
    throw new TypeError(`A root set has ${ROOT_KEYS} public keys.`);
  }
  if (roots.some((root, index) => roots.slice(0, index).some(previous => equal(previous, root)))) {
    throw new TypeError('Root public keys must be distinct.');
  }
  return sha256(frame([LABEL, ...roots])).subarray(0, 16);
}
