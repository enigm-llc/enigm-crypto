import type {DriverOptions} from './driver.js';
import {encodeBase64} from '../core/base64.js';
import type {Peer} from './types.js';

/** One unit admits one delivery or one bounded round of session retries. */
export interface ReceiveBudget {
  readonly windowMs: number;
  readonly perDevice: number;
  readonly perAccount: number;
}

// Keep legacy hosts bounded even if they never opt into remote limits.
const DEFAULT_BUDGET: ReceiveBudget = Object.freeze({windowMs: 60_000, perDevice: 12, perAccount: 8});

export type ReceiveLimits = Pick<ReceiveBudget, 'perDevice' | 'perAccount'>;

/** A service may tighten a local one-minute window but cannot enlarge or reset it. */
export function effectiveReceiveBudget(local: ReceiveBudget = DEFAULT_BUDGET, remote?: ReceiveLimits): ReceiveBudget {
  const {windowMs, perDevice, perAccount} = local;
  if (![windowMs, perDevice, perAccount].every(n => Number.isSafeInteger(n) && n > 0) || perAccount > perDevice) {
    throw new RangeError('Invalid local receive budget.');
  }
  if (remote === undefined) return {windowMs, perDevice, perAccount};
  if (windowMs !== 60_000 || ![remote.perDevice, remote.perAccount].every(n => Number.isSafeInteger(n) && n > 0)
      || remote.perAccount >= remote.perDevice) {
    throw new RangeError('Invalid service receive budget or time unit.');
  }
  return {windowMs, perDevice: Math.min(perDevice, remote.perDevice), perAccount: Math.min(perAccount, remote.perAccount)};
}

export class ReceiveDeferred extends Error {
  /** `cause`: what else stopped the same pump, kept with the deferral. */
  constructor(readonly retryAt: number, options?: {cause?: unknown}) {
    super('Receive budget exhausted. Resume the queue at retryAt.', options);
  }
}

type Entry = {at: number; account: string};
const STORAGE = 'receive-window-v1';

// The driver has one writer per device. Charge before work, including failed calls.
// The durable window contains at most perDevice entries, independent of sender count.
export async function admit(host: DriverOptions, from: Peer, remote?: ReceiveLimits): Promise<void> {
  const {windowMs, perDevice, perAccount} = effectiveReceiveBudget(host.receiveBudget, remote);
  const now = host.now();
  if (!Number.isSafeInteger(now) || now < 0) {
    throw new RangeError('Invalid receive budget or clock.');
  }
  const raw = await host.load(STORAGE);
  const entries: Entry[] = raw === undefined ? [] : JSON.parse(raw);
  if (!Array.isArray(entries) || entries.some(e => !Number.isSafeInteger(e.at) || typeof e.account !== 'string')) {
    throw new Error('Invalid receive window.');
  }
  const active = entries.filter(e => now - e.at < windowMs);
  const account = encodeBase64(from.accountId);
  const own = active.filter(e => e.account === account);
  if (own.length >= perAccount || active.length >= perDevice) {
    // After a reduction several entries may have to expire before the next admission.
    const ready = (rows: Entry[], cap: number) => rows.length < cap ? 0 :
      rows.map(e => e.at).sort((a, b) => a - b)[rows.length - cap]! + windowMs;
    throw new ReceiveDeferred(Math.max(ready(own, perAccount), ready(active, perDevice)));
  }
  active.push({at: now, account});
  await host.save(STORAGE, JSON.stringify(active));
}
