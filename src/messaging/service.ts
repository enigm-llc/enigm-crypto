import type {AccountProof, Peer, Published, SignedEntry} from './types.js';
import {type Bytes, chunks, frame, number, toFlag, toNumber, unframe} from './wire.js';

/** Sends one operation of the service API and returns its answer. The application supplies it, with its own authentication. */
export type ServicePost = (operation: string, body: Bytes) => Promise<Bytes>;

/** An item of a device's queue, in the order the service accepted it. */
export interface QueueItem {
  readonly reference: number;
  readonly from: Peer;
  /** Absent for packets that carry no message: linking, history keys, verified marks. */
  readonly conversationId?: Bytes;
  readonly messageId?: Bytes;
  readonly contentHash?: Bytes;
  readonly packet: Bytes;
  /** The message was deleted before delivery: pass the packet to `receiveDeleted`. */
  readonly deleted: boolean;
  readonly epoch: number;
}

/** A packet the service accepted for a device, with the epoch read from it. */
export interface Accepted {
  readonly device: Peer;
  readonly epoch: number;
}

const EMPTY = new Uint8Array();
const at = (parts: Bytes[], index: number): Bytes => {
  const part = parts[index];
  if (part === undefined) throw new TypeError('The service returned fewer fields than expected.');
  return part;
};
const optional = (bytes: Bytes): Bytes | undefined => (bytes.length ? bytes : undefined);
const list = (items: readonly Bytes[][]): Bytes => frame(items.map(item => frame(item)));
const packetsField = (packets: readonly {to: Peer; packet: Bytes}[]): Bytes =>
  list(packets.map(item => [item.to.accountId, item.to.deviceId, item.packet]));
const published = (parts: Bytes[], index: number): Published | undefined =>
  at(parts, index).length ? {encoded: at(parts, index), signature: at(parts, index + 1)} : undefined;
const accepted = (field: Bytes): Accepted[] => unframe(field).map(item => {
  const parts = unframe(item);
  return {device: {accountId: at(parts, 0), deviceId: at(parts, 1)}, epoch: toNumber(at(parts, 2))};
});

/**
 * The service API as typed calls. It carries bytes between the core and the
 * service and holds no state and no key. Every call is one request.
 */
export class ServiceClient {
  constructor(private readonly post: ServicePost) {}

  private async call(operation: string, fields: readonly Bytes[] = []): Promise<Bytes[]> {
    return unframe(await this.post(operation, frame(fields)));
  }

  /** Appends an entry to the account's device list, or starts its first or next era. */
  async appendEntry(entry: SignedEntry): Promise<{era: number; seq: number}> {
    const parts = await this.call('entry/append', [entry.encoded, entry.signature]);
    return {era: toNumber(at(parts, 0)), seq: toNumber(at(parts, 1))};
  }

  /** The entries of the account's list from `fromSeq`; `count` limits how many (0 for all). */
  async deviceList(accountId: Bytes, fromSeq = 0, count = 0): Promise<{era: number; entries: SignedEntry[]}> {
    const parts = await this.call('list/get', [accountId, number(fromSeq), number(count)]);
    const entries = unframe(at(parts, 1)).map(item => {
      const fields = unframe(item);
      return {encoded: at(fields, 0), signature: at(fields, 1)};
    });
    return {era: toNumber(at(parts, 0)), entries};
  }

  /**
   * Ties the signed-in device of this session to its protocol device. `signature` is
   * `proveDevice` over the binding challenge of the service.
   */
  async bindDevice(deviceId: Bytes, time: number, signature: Bytes): Promise<void> {
    await this.call('device/bind', [deviceId, number(time), signature]);
  }

  /** Devices removed from the console that this device signs out of the list, without asking the user. */
  async pendingRemovals(): Promise<Bytes[]> {
    return unframe(at(await this.call('removals/pending'), 0));
  }

  /** On a new device, before it is linked: what an existing device needs to add it. */
  async register(identityPublicKey: Bytes, setupKey: Published, receiveKey: Published): Promise<void> {
    await this.call('registration/put', [identityPublicKey, setupKey.encoded, setupKey.signature, receiveKey.encoded, receiveKey.signature]);
  }

  async pendingRegistration(): Promise<{identityPublicKey: Bytes; setupKey: Published; receiveKey: Published} | undefined> {
    const parts = await this.call('registration/get');
    const [setupKey, receiveKey] = [published(parts, 1), published(parts, 3)];
    return setupKey && receiveKey ? {identityPublicKey: at(parts, 0), setupKey, receiveKey} : undefined;
  }

  async publishKey(kind: 'setup' | 'receive', key: Published): Promise<void> {
    await this.call('key/publish', [number(kind === 'setup' ? 1 : 2), key.encoded, key.signature]);
  }

  async publishedKeys(device: Peer): Promise<{setupKey?: Published; receiveKey?: Published}> {
    const parts = await this.call('keys/get', [device.accountId, device.deviceId]);
    const [setupKey, receiveKey] = [published(parts, 0), published(parts, 2)];
    return {...(setupKey ? {setupKey} : {}), ...(receiveKey ? {receiveKey} : {})};
  }

  /**
   * Appends an entry to a conversation's membership chain. The service
   * refuses, with status 409, an entry that does not continue the last one it
   * holds; fetch the chain, accept it and sign again.
   */
  async appendMembership(conversationId: Bytes, entry: SignedEntry): Promise<{seq: number}> {
    const parts = await this.call('membership/append', [conversationId, entry.encoded, entry.signature]);
    return {seq: toNumber(at(parts, 0))};
  }

  /** The entries of a conversation's chain from `fromSeq`; `count` limits how many (0 for all). */
  async membershipEntries(conversationId: Bytes, fromSeq = 0, count = 0): Promise<SignedEntry[]> {
    const parts = await this.call('membership/get', [conversationId, number(fromSeq), number(count)]);
    return unframe(at(parts, 0)).map(item => {
      const fields = unframe(item);
      return {encoded: at(fields, 0), signature: at(fields, 1)};
    });
  }

  /** Stores the object of a message. `accounts` are the accounts it is for, as given to `send`. */
  async putObject(object: Bytes, accounts: readonly Bytes[] = []): Promise<{messageId: Bytes; contentHash: Bytes}> {
    const parts = await this.call('object/put', [object, frame(accounts)]);
    return {messageId: at(parts, 0), contentHash: at(parts, 1)};
  }

  async object(messageId: Bytes): Promise<Bytes> {
    return at(await this.call('object/get', [messageId]), 0);
  }

  /** Packets of a message, in one or several requests. Pass each accepted epoch to `MessagingClient.accepted` when the report comes. */
  async putPackets(messageId: Bytes, packets: readonly {to: Peer; packet: Bytes}[]): Promise<Accepted[]> {
    return accepted(at(await this.call('packets/put', [messageId, packetsField(packets)]), 0));
  }

  /** Packets that carry no message: linking, history keys, verified marks, session requests. */
  async putDetached(packets: readonly {to: Peer; packet: Bytes}[]): Promise<void> {
    await this.call('detached/put', [packetsField(packets)]);
  }

  /** Authenticated, per-minute packet limits. Older services do not expose this operation. */
  async receiveLimits(): Promise<import('./receive-budget.js').ReceiveLimits> {
    const parts = await this.call('queue/limits');
    if (parts.length !== 2) throw new Error('Invalid receive limits response.');
    return {perDevice: toNumber(at(parts, 0)), perAccount: toNumber(at(parts, 1))};
  }

  async queue(after = 0, limit = 200): Promise<QueueItem[]> {
    const parts = await this.call('queue/get', [number(after), number(limit)]);
    return unframe(at(parts, 0)).map(item => {
      const fields = unframe(item);
      const [conversationId, messageId, contentHash] = [optional(at(fields, 3)), optional(at(fields, 4)), optional(at(fields, 5))];
      return {
        reference: toNumber(at(fields, 0)),
        from: {accountId: at(fields, 1), deviceId: at(fields, 2)},
        ...(conversationId ? {conversationId} : {}), ...(messageId ? {messageId} : {}), ...(contentHash ? {contentHash} : {}),
        packet: at(fields, 6),
        deleted: toFlag(at(fields, 7)),
        epoch: toNumber(at(fields, 8)),
      };
    });
  }

  /** The packet was processed. The capsule, when the core returned one, is kept for the account's history. */
  async acknowledge(reference: number, capsule?: Bytes): Promise<void> {
    await this.call('queue/acknowledge', [number(reference), capsule ?? EMPTY]);
  }

  /** The sender's own capsule of a message it sent. */
  async putCapsule(messageId: Bytes, capsule: Bytes): Promise<void> {
    await this.call('capsule/put', [messageId, capsule]);
  }

  async capsule(messageId: Bytes): Promise<Bytes | undefined> {
    return optional(at(await this.call('capsule/get', [messageId]), 0));
  }

  /** Which packets this device sent were processed, each reported once. */
  async acceptances(): Promise<Accepted[]> {
    return accepted(at(await this.call('acceptances/take'), 0));
  }

  async deleteMessage(messageId: Bytes): Promise<void> {
    await this.call('message/delete', [messageId]);
  }

  async history(): Promise<{epoch: number; check?: Bytes}> {
    const parts = await this.call('history/get');
    const check = optional(at(parts, 1));
    return {epoch: toNumber(at(parts, 0)), ...(check ? {check} : {})};
  }

  async rotateHistory(fromEpoch: number, check: Bytes, link?: Bytes): Promise<void> {
    await this.call('history/rotate', [number(fromEpoch), check, link ?? EMPTY]);
  }

  async historyLink(fromEpoch: number): Promise<Bytes | undefined> {
    return optional(at(await this.call('history/link', [number(fromEpoch)]), 0));
  }

  /** Erases the communications of the account. Devices, keys, contacts and verified marks stay. */
  async emptyAccount(): Promise<void> {
    await this.call('account/empty');
  }

  /** When the account was last emptied, so that this device drops what it holds. */
  async emptiedAt(): Promise<number | undefined> {
    const time = optional(at(await this.call('account/emptied'), 0));
    return time ? toNumber(time) : undefined;
  }

  async checkpoint(): Promise<{note: Bytes; size: number}> {
    const parts = await this.call('checkpoint/get');
    return {note: at(parts, 0), size: toNumber(at(parts, 1))};
  }

  async consistency(fromSize: number, size: number): Promise<Bytes[]> {
    return chunks(at(await this.call('checkpoint/consistency', [number(fromSize), number(size)]), 0), 32);
  }

  /**
   * The proof of an account's state under the checkpoint the service holds: the list as it stood
   * at entry `seq`. Fetch the list with `deviceList(accountId, 0, seq + 1)` and give both to
   * `acceptList`. Nothing is returned for an account that checkpoint does not cover yet: ask
   * again after the next one.
   */
  async accountProof(accountId: Bytes): Promise<{proof: AccountProof; size: number; seq: number} | undefined> {
    const parts = await this.call('account/proof', [accountId]);
    const size = toNumber(at(parts, 0));
    if (size === 0) return undefined;
    const ancestors = unframe(at(parts, 8)).map(item => {
      const fields = unframe(item);
      return {key: at(fields, 0), value: at(fields, 1), sibling: at(fields, 2), right: toFlag(at(fields, 3))};
    });
    return {
      size,
      seq: toNumber(at(parts, 1)),
      proof: {lastEvent: at(parts, 2), mapRoot: at(parts, 3), inclusion: chunks(at(parts, 4), 32), value: at(parts, 5), left: at(parts, 6), right: at(parts, 7), ancestors},
    };
  }

  /**
   * The signed policy for the application's set of root keys (`rootSetId`). A service that
   * retired that set answers with status 426: the application must be updated. Without the
   * set, a service answers with its first one, as services did before root sets.
   */
  async policy(rootSet?: Bytes): Promise<Bytes> {
    return at(await this.call('policy/get', rootSet ? [rootSet] : []), 0);
  }
}
