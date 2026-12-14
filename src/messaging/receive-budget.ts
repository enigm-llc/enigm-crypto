import type {DriverHost} from './driver.js';
import {encodeBase64} from '../core/base64.js';
import type {Peer} from './types.js';

/** One unit admits one delivery or one bounded round of session retries. */
export interface ReceiveBudget {
  readonly windowMs: number;
  readonly perDevice: number;
  readonly perAccount: number;
}

export class ReceiveDeferred extends Error {
  constructor(readonly retryAt: number) {
    super('Receive budget exhausted. Resume the queue at retryAt.');
  }
}

type Entry = {at: number; account: string};
const STORAGE = 'receive-window-v1';

// The driver has one writer per device. Charge before work, including failed calls.
// The durable window contains at most perDevice entries, independent of sender count.
export async function admit(host: DriverHost, from: Peer): Promise<void> {
  const {windowMs, perDevice, perAccount} = host.receiveBudget;
  const now = host.now();
  if (![windowMs, perDevice, perAccount].every(n => Number.isSafeInteger(n) && n > 0)
      || perAccount > perDevice || !Number.isSafeInteger(now) || now < 0) {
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
    const full = own.length >= perAccount ? own : active;
    throw new ReceiveDeferred(full.reduce((first, e) => Math.min(first, e.at), Infinity) + windowMs);
  }
  active.push({at: now, account});
  await host.save(STORAGE, JSON.stringify(active));
}
