import {decodeBase64, encodeBase64} from '../core/base64.js';
import type {DriverOptions} from './driver.js';
import type {Peer} from './types.js';
import {type Bytes, frame, unframe} from './wire.js';

const STORAGE = 'deferred-retry';
const key = (peer: Peer) => encodeBase64(frame([peer.accountId, peer.deviceId]));
type Pending = {peer: Peer; sessions: readonly Bytes[]};

// A single writer owns this device journal. Each peer keeps its own resume point.
// A single record is also the original on-disk format.
export class RetryJournal {
  private readonly records = new Map<string, Pending>();

  constructor(private readonly host: DriverOptions) {}

  async load(): Promise<Pending[]> {
    this.records.clear();
    const raw = await this.host.load(STORAGE);
    if (!raw) return [];
    for (const record of raw.split('.')) {
      const [accountId, deviceId, ...sessions] = unframe(decodeBase64(record));
      if (!accountId || accountId.length < 16 || accountId.length > 64 || deviceId?.length !== 16 || !sessions.length) {
        throw new Error('Invalid deferred peer.');
      }
      const peer = {accountId, deviceId};
      this.records.set(key(peer), {peer, sessions});
    }
    return Array.from(this.records.values());
  }

  // Leave further packets unacknowledged until there is room for another peer.
  canTake(peer: Peer): boolean {
    return this.records.size < 128 && !this.records.has(key(peer));
  }

  async update(peer: Peer, sessions: readonly Bytes[]): Promise<void> {
    if (sessions.length) this.records.set(key(peer), {peer, sessions});
    else this.records.delete(key(peer));
    const records = Array.from(this.records.values(), entry =>
      encodeBase64(frame([entry.peer.accountId, entry.peer.deviceId, ...entry.sessions])));
    await this.host.save(STORAGE, records.join('.'));
  }
}
