import {run, type Bridge} from './bridge.js';
import type {
  AccountProof, Action, Checkpoint, Content, Created, Delivery, EncryptedFile, HistoryRotation, Joined,
  ListChange, Maintenance, Membership, MembershipAccepted, MembershipChange, MembershipEntryHeader,
  MembershipObservation, MembershipRole, Notice, Opened, Packet, Peer, Policy, Published, Received, Retried,
  Sent, SignedEntry, State, StoreOptions, VerifiedDeviceList,
  ObjectHeader, PublishedKeyOwner,
} from './types.js';
import {
  type Bytes, Op, chunks, concat, flag, frame, fromUtf8, number, optional, orEmpty, toFlag, toNumber,
  unframe, utf8,
} from './wire.js';

function at(parts: readonly Bytes[], index: number): Bytes {
  const part = parts[index];
  if (part === undefined) throw new RangeError('the core returned fewer fields than expected');
  return part;
}

function peerFields(peer: Peer): Bytes[] {
  return [peer.accountId, peer.deviceId];
}

function toPeers(field: Bytes): Peer[] {
  return unframe(field).map(item => {
    const parts = unframe(item);
    return {accountId: at(parts, 0), deviceId: at(parts, 1)};
  });
}

function toPackets(field: Bytes): Packet[] {
  return unframe(field).map(item => {
    const parts = unframe(item);
    return {to: {accountId: at(parts, 0), deviceId: at(parts, 1)}, packet: at(parts, 2)};
  });
}

function toNotice(code: Bytes, extra: Bytes): Notice {
  switch (toNumber(code)) {
    case 1: return {kind: 'session-dropped'};
    case 2: return {kind: 'link-offer'};
    case 3: return {kind: 'link-accept', offerTranscript: extra};
    case 4: return {kind: 'history-key'};
    case 5: return {kind: 'verified'};
    default: return {kind: 'nothing'};
  }
}

function toActions(field: Bytes): Action[] {
  return unframe(field).map((item): Action => {
    const parts = unframe(item);
    switch (at(parts, 0)[0]) {
      case 1: return {kind: 'fetch-list', accountId: at(parts, 1)};
      case 2: return {kind: 'fetch-keys', peer: {accountId: at(parts, 1), deviceId: at(parts, 2)}};
      case 3: return {kind: 'alert', reason: at(parts, 1)};
      default: throw new RangeError('unknown action');
    }
  });
}

function entriesField(entries: readonly SignedEntry[]): Bytes {
  return frame(entries.map(entry => frame([entry.encoded, entry.signature])));
}

const roleByte = (role: MembershipRole): Bytes => Uint8Array.of(role === 'administrator' ? 1 : 0);
const toRole = (field: Bytes): MembershipRole => (toFlag(field) ? 'administrator' : 'member');

function changesField(changes: readonly MembershipChange[]): Bytes {
  return frame(changes.map(change => {
    switch (change.kind) {
      case 'add': return frame([Uint8Array.of(1), change.accountId, roleByte(change.role)]);
      case 'remove': return frame([Uint8Array.of(2), change.accountId, Uint8Array.of(0)]);
      case 'role': return frame([Uint8Array.of(3), change.accountId, roleByte(change.role)]);
    }
  }));
}

function toChanges(field: Bytes): MembershipChange[] {
  return unframe(field).map((item): MembershipChange => {
    const parts = unframe(item);
    const accountId = at(parts, 1);
    switch (at(parts, 0)[0]) {
      case 1: return {kind: 'add', accountId, role: toRole(at(parts, 2))};
      case 2: return {kind: 'remove', accountId};
      case 3: return {kind: 'role', accountId, role: toRole(at(parts, 2))};
      default: throw new RangeError('unknown membership change');
    }
  });
}

function proofField(proof: AccountProof | undefined): Bytes {
  if (proof === undefined) return new Uint8Array(0);
  const ancestors = frame(proof.ancestors.map(ancestor =>
    frame([ancestor.key, ancestor.value, ancestor.sibling, flag(ancestor.right)])));
  return frame([proof.lastEvent, proof.mapRoot, concat(proof.inclusion), proof.value, proof.left, proof.right, ancestors]);
}

function published(parts: readonly Bytes[], index: number): Published | undefined {
  const encoded = optional(at(parts, index));
  return encoded === undefined ? undefined : {encoded, signature: at(parts, index + 1)};
}

function required(parts: readonly Bytes[], index: number): Published {
  const value = published(parts, index);
  if (value === undefined) throw new RangeError('the core returned no key');
  return value;
}

function storeFields(options: StoreOptions): Bytes[] {
  return [utf8(options.path), options.storageKey, number(options.knownGeneration), options.deviceSecret, options.accountId];
}

function withOptional<T extends object, K extends string>(value: T, key: K, optionalValue: Bytes | undefined): T & {readonly [P in K]?: Bytes} {
  return optionalValue === undefined ? value : {...value, [key]: optionalValue} as T & {readonly [P in K]?: Bytes};
}

/**
 * Checks that need no device: usable wherever the core is reachable.
 */
export class Verifier {
  constructor(protected readonly bridge: Bridge) {}

  protected run(operation: number, fields: readonly Bytes[]): Promise<Bytes[]> {
    return run(this.bridge, operation, fields);
  }

  async identityKeyId(identityPublicKey: Bytes): Promise<Bytes> {
    return at(await this.run(Op.identityKeyId, [identityPublicKey]), 0);
  }

  /** True only if both signatures of the hybrid signature verify. */
  async verifySignature(identityPublicKey: Bytes, purpose: string, message: Bytes, signature: Bytes): Promise<boolean> {
    return toFlag(at(await this.run(Op.verifySignature, [identityPublicKey, utf8(purpose), message, signature]), 0));
  }

  /** The sixty digits two users compare, from the first entry of each account's device list. */
  async verificationCode(firstGenesis: Bytes, secondGenesis: Bytes): Promise<string> {
    return fromUtf8(at(await this.run(Op.verificationCode, [firstGenesis, secondGenesis]), 0));
  }

  async acceptPolicy(signed: Bytes, rootKeys: readonly Bytes[], heldSerial: number, now: number): Promise<Policy> {
    const parts = await this.run(Op.policyAccept, [signed, frame(rootKeys), number(heldSerial), number(now)]);
    return {encoded: at(parts, 0), serial: toNumber(at(parts, 1)), expires: toNumber(at(parts, 2))};
  }

  async verifyCheckpoint(note: Bytes, policy: Bytes, now: number): Promise<Checkpoint> {
    const parts = await this.run(Op.checkpointVerify, [note, policy, number(now)]);
    return {origin: fromUtf8(at(parts, 0)), size: toNumber(at(parts, 1)), root: at(parts, 2)};
  }

  /** Replays a device list from its first entry and returns who is in it. */
  async verifyDeviceList(entries: readonly SignedEntry[]): Promise<VerifiedDeviceList> {
    const parts = await this.run(Op.deviceListVerify, [entriesField(entries)]);
    const devices = unframe(at(parts, 4)).map(item => {
      const fields = unframe(item);
      return {deviceId: at(fields, 0), identityPublicKey: at(fields, 1)};
    });
    return {era: toNumber(at(parts, 0)), seq: toNumber(at(parts, 1)), head: at(parts, 2), genesis: at(parts, 3), devices, accountId: at(parts, 5), previousEraHead: at(parts, 6)};
  }

  /**
   * Checks a published setup or receive key against the identity key of the
   * device and returns whom it names. A service calls this before it stores
   * a key; a signature that does not verify is rejected.
   */
  async verifyPublishedKey(kind: 'setup' | 'receive', identityPublicKey: Bytes, key: Published): Promise<PublishedKeyOwner> {
    const parts = await this.run(Op.publishedKeyVerify, [number(kind === 'setup' ? 1 : 2), identityPublicKey, key.encoded, key.signature]);
    return {
      accountId: at(parts, 0), deviceId: at(parts, 1), serial: toNumber(at(parts, 2)),
      notBefore: toNumber(at(parts, 3)), notAfter: toNumber(at(parts, 4)), keyId: at(parts, 5),
    };
  }

  /**
   * Reads a membership entry as a service does before appending it (section
   * 8.5): who signed it, where it goes and its entry hash. The signature is
   * verified by the members, not here.
   */
  async inspectMembershipEntry(entry: SignedEntry): Promise<MembershipEntryHeader> {
    const parts = await this.run(Op.membershipInspect, [entry.encoded, entry.signature]);
    return {
      conversationId: at(parts, 0), seq: toNumber(at(parts, 1)), previous: at(parts, 2),
      signer: {accountId: at(parts, 3), deviceId: at(parts, 4)}, time: toNumber(at(parts, 5)),
      entryHash: at(parts, 6), changes: toChanges(at(parts, 7)),
    };
  }

  /**
   * Reads the clear header of a message object and computes its content
   * hash, as a service does when it stores the object. Needs a core built
   * with key establishment (the WebAssembly file has it).
   */
  async inspectObject(object: Bytes): Promise<ObjectHeader> {
    const parts = await this.run(Op.objectInspect, [object]);
    return {
      conversationId: at(parts, 0), messageId: at(parts, 1), from: {accountId: at(parts, 2), deviceId: at(parts, 3)},
      retention: toNumber(at(parts, 4)), contentHash: at(parts, 5),
    };
  }
}

/** The purpose of the signature `proveDevice` makes. */
export const SERVICE_PROOF_PURPOSE = 'service proof';

/** The key a one-shot envelope is encrypted to, as its owner holds it. */
export interface EnvelopeKey {
  /** The encoded key, as published. */
  readonly encoded: Bytes;
  /** 208 secret bytes: X25519 key, ML-KEM seed and FrodoKEM randomness. */
  readonly privateKey: Bytes;
}

/**
 * One-shot envelopes: a payload encrypted to a published key and signed by
 * the sender, without a session. For uses outside messaging, where the keys
 * are held by the caller. Random bytes are supplied by the caller, from the
 * platform's generator.
 */
export class Envelopes extends Verifier {
  /** The public key of an identity. `seeds` is 64 secret bytes: Ed25519 seed, then ML-DSA seed. */
  async identityPublicKey(seeds: Bytes): Promise<Bytes> {
    return at(await this.run(Op.identityPublicKey, [seeds]), 0);
  }

  /** A hybrid signature. `randomness` is 32 fresh random bytes. */
  async sign(seeds: Bytes, purpose: string, message: Bytes, randomness: Bytes): Promise<Bytes> {
    return at(await this.run(Op.sign, [seeds, utf8(purpose), message, randomness]), 0);
  }

  /**
   * Publishes a key that envelopes can be sent to. `privateKey` is 208 fresh
   * random bytes that the caller keeps; `randomness` is 32 more.
   */
  async createKey(seeds: Bytes, privateKey: Bytes, owner: {accountId: Bytes; deviceId: Bytes; serial: number; notBefore: number; notAfter: number}, randomness: Bytes): Promise<Published> {
    const parts = await this.run(Op.setupKeyCreate, [
      seeds, privateKey, owner.accountId, owner.deviceId, number(owner.serial), number(owner.notBefore),
      number(owner.notAfter), randomness,
    ]);
    return {encoded: at(parts, 0), signature: at(parts, 1)};
  }

  /**
   * Encrypts `payload` for the holder of `key`, which must be signed by
   * `recipientIdentity`. `context` names the application, the purpose and the
   * objects involved. `randomness` is 204 fresh random bytes.
   */
  async seal(seeds: Bytes, recipientIdentity: Bytes, key: Published, context: Bytes, payload: Bytes, now: number, randomness: Bytes): Promise<Bytes> {
    return at(await this.run(Op.envelopeSeal, [seeds, recipientIdentity, key.encoded, key.signature, context, payload, number(now), randomness]), 0);
  }

  /** Who an envelope claims to come from. Nothing is authentic until `open` succeeds. */
  async sender(ownIdentity: Bytes, key: EnvelopeKey, context: Bytes, envelope: Bytes, now: number): Promise<{identityKeyId: Bytes; transcript: Bytes}> {
    const parts = await this.run(Op.envelopeSender, [ownIdentity, key.encoded, key.privateKey, context, envelope, number(now)]);
    return {identityKeyId: at(parts, 0), transcript: at(parts, 1)};
  }

  /**
   * Opens an envelope and verifies that `senderIdentity` signed it. Keep
   * `transcript` to refuse the same envelope a second time.
   */
  async open(ownIdentity: Bytes, key: EnvelopeKey, context: Bytes, envelope: Bytes, now: number, senderIdentity: Bytes): Promise<{payload: Bytes; transcript: Bytes}> {
    const parts = await this.run(Op.envelopeOpen, [ownIdentity, key.encoded, key.privateKey, context, envelope, number(now), senderIdentity]);
    return {payload: at(parts, 2), transcript: at(parts, 1)};
  }
}

/**
 * A device of an account. Every method that changes state returns the store's
 * generation; the application notes it outside the store before it lets
 * anything the call produced leave the device.
 */
export class MessagingClient extends Verifier {
  /** A new account, or a new era of an existing one, with this device as its first. */
  static async create(bridge: Bridge, options: StoreOptions, now: number, era = 0, previousEraHead: Bytes = new Uint8Array(64)): Promise<{client: MessagingClient; created: Created}> {
    const client = new MessagingClient(bridge);
    const parts = await client.run(Op.create, [...storeFields(options), number(now), number(era), previousEraHead]);
    const created = {
      deviceId: at(parts, 0),
      entry: {encoded: at(parts, 1), signature: at(parts, 2)},
      setupKey: required(parts, 3),
      receiveKey: required(parts, 5),
      generation: toNumber(at(parts, 7)),
    };
    return {client, created};
  }

  /** A device that will be added to an existing account by linking. */
  static async join(bridge: Bridge, options: StoreOptions, now: number): Promise<{client: MessagingClient; joined: Joined}> {
    const client = new MessagingClient(bridge);
    const parts = await client.run(Op.join, [...storeFields(options), number(now)]);
    const joined = {
      deviceId: at(parts, 0),
      identityPublicKey: at(parts, 1),
      setupKey: required(parts, 2),
      receiveKey: required(parts, 4),
      generation: toNumber(at(parts, 6)),
    };
    return {client, joined};
  }

  static async open(bridge: Bridge, options: StoreOptions, deviceId: Bytes): Promise<{client: MessagingClient; opened: Opened}> {
    const client = new MessagingClient(bridge);
    const parts = await client.run(Op.open, [...storeFields(options), deviceId]);
    return {client, opened: {restored: toFlag(at(parts, 0)), generation: toNumber(at(parts, 1))}};
  }

  /** Closes the store. The core drops the keys it holds; copies of the caller stay. */
  async lock(): Promise<void> {
    await this.run(Op.close, []);
  }

  async state(): Promise<State> {
    const parts = await this.run(Op.state, []);
    return {
      generation: toNumber(at(parts, 0)),
      restored: toFlag(at(parts, 1)),
      accountId: at(parts, 2),
      deviceId: at(parts, 3),
      identityPublicKey: at(parts, 4),
      checkpointSize: toNumber(at(parts, 5)),
    };
  }

  /**
   * Publishes the keys that are due and deletes private keys that are no
   * longer needed. `queueEmpty` says that the device has emptied its packet
   * queue since the last call.
   */
  async maintenance(now: number, queueEmpty: boolean): Promise<Maintenance> {
    const parts = await this.run(Op.maintenance, [number(now), flag(queueEmpty)]);
    const base = {rotateHistory: toFlag(at(parts, 4)), policyExpired: toFlag(at(parts, 5)), generation: toNumber(at(parts, 6))};
    const receiveKey = published(parts, 0);
    const setupKey = published(parts, 2);
    return {...base, ...(receiveKey ? {receiveKey} : {}), ...(setupKey ? {setupKey} : {})};
  }

  async usePolicy(signed: Bytes, rootKeys: readonly Bytes[], now: number): Promise<number> {
    return toNumber(at(await this.run(Op.acceptPolicy, [signed, frame(rootKeys), number(now)]), 0));
  }

  /** `consistency` proves that the checkpoint extends the one held; empty for the first. */
  async useCheckpoint(note: Bytes, consistency: readonly Bytes[], now: number): Promise<number> {
    return toNumber(at(await this.run(Op.acceptCheckpoint, [note, concat(consistency), number(now)]), 0));
  }

  /**
   * Accepts entries of an account's device list, and a proof from the log if
   * there is one. Devices are sent to only once a proof covers them.
   */
  async acceptList(accountId: Bytes, entries: readonly SignedEntry[], proof?: AccountProof): Promise<ListChange> {
    const parts = await this.run(Op.acceptList, [accountId, entriesField(entries), proofField(proof)]);
    return {
      newEra: toFlag(at(parts, 0)),
      added: chunks(at(parts, 1), 16),
      removed: chunks(at(parts, 2), 16),
      generation: toNumber(at(parts, 3)),
    };
  }

  async acceptKeys(peer: Peer, keys: {setupKey?: Published; receiveKey?: Published}, now: number): Promise<number> {
    const parts = await this.run(Op.acceptKeys, [
      ...peerFields(peer),
      orEmpty(keys.setupKey?.encoded), orEmpty(keys.setupKey?.signature),
      orEmpty(keys.receiveKey?.encoded), orEmpty(keys.receiveKey?.signature),
      number(now),
    ]);
    return toNumber(at(parts, 0));
  }

  /**
   * Signs the next entry of a conversation's membership chain, or its first
   * entry when none is held: the first must add this account as an
   * administrator. Nothing is stored; give the entry to the service, then
   * pass it to `acceptMembership`.
   */
  async signMembership(conversationId: Bytes, changes: readonly MembershipChange[], now: number): Promise<SignedEntry> {
    const parts = await this.run(Op.membershipSign, [conversationId, changesField(changes), number(now)]);
    return {encoded: at(parts, 0), signature: at(parts, 1)};
  }

  /**
   * Accepts entries of a conversation's chain, in order. When device lists
   * must be fetched first, nothing is applied and the actions say which. A
   * different entry at a position held rejects with status `rejected` and
   * marks the conversation as forked.
   */
  async acceptMembership(conversationId: Bytes, entries: readonly SignedEntry[], now: number): Promise<MembershipAccepted> {
    const parts = await this.run(Op.membershipAccept, [conversationId, entriesField(entries), number(now)]);
    const accepted = {actions: toActions(at(parts, 2)), generation: toNumber(at(parts, 3))};
    return toFlag(at(parts, 0)) ? {...accepted, seq: toNumber(at(parts, 1))} : accepted;
  }

  /** The chain held for a conversation, or nothing for a conversation without one. */
  async membership(conversationId: Bytes): Promise<Membership | undefined> {
    const parts = await this.run(Op.membership, [conversationId]);
    if (!toFlag(at(parts, 0))) return undefined;
    const members = unframe(at(parts, 4)).map(item => {
      const fields = unframe(item);
      return {accountId: at(fields, 0), role: toRole(at(fields, 1))};
    });
    return {seq: toNumber(at(parts, 1)), head: at(parts, 2), forked: toFlag(at(parts, 3)), members, former: unframe(at(parts, 5))};
  }

  /** Compares what a member says it holds (its `seq` and 16 bytes of its head) with the chain held. */
  async observeMembership(conversationId: Bytes, seq: number, head: Bytes): Promise<MembershipObservation> {
    const code = toNumber(at(await this.run(Op.membershipObserve, [conversationId, number(seq), head]), 0));
    return code === 0 ? 'same' : code === 1 ? 'behind' : 'fork';
  }

  /** Drops the chain of a conversation this device no longer keeps. */
  async forgetMembership(conversationId: Bytes): Promise<number> {
    return toNumber(at(await this.run(Op.membershipForget, [conversationId]), 0));
  }

  /** The devices a message to these accounts goes to. */
  async recipients(accountIds: readonly Bytes[]): Promise<Peer[]> {
    return toPeers(at(await this.run(Op.recipients, [frame(accountIds)]), 0));
  }

  /** Creates the sending session to a device. Do this ahead of need, never when a chat is opened. */
  async prepareSession(peer: Peer, now: number): Promise<number> {
    return toNumber(at(await this.run(Op.prepareSession, [...peerFields(peer), number(now)]), 1));
  }

  /**
   * Encrypts a message for every device of these accounts. The sender's own
   * account belongs in the list, so that its other devices receive it too.
   */
  async send(conversationId: Bytes, accountIds: readonly Bytes[], content: Content, now: number, kept = true): Promise<Sent> {
    const parts = await this.run(Op.send, [
      conversationId, frame(accountIds), number(kept ? 0 : 1), number(content.contentType),
      number(content.sentAt), content.body, number(now),
    ]);
    const sent = {
      object: at(parts, 0),
      contentHash: at(parts, 1),
      messageId: at(parts, 2),
      packets: toPackets(at(parts, 3)),
      missing: toPeers(at(parts, 4)),
      generation: toNumber(at(parts, 6)),
    };
    return withOptional(sent, 'capsule', optional(at(parts, 5)));
  }

  /** Packets of a message already sent, for devices whose sessions exist now. */
  async sendRemaining(conversationId: Bytes, messageId: Bytes, peers: readonly Peer[]): Promise<{packets: Packet[]; generation: number}> {
    const parts = await this.run(Op.sendRemaining, [conversationId, messageId, frame(peers.map(peer => frame(peerFields(peer))))]);
    return {packets: toPackets(at(parts, 0)), generation: toNumber(at(parts, 1))};
  }

  /** The service accepted, for this device, a packet of the given epoch. */
  async accepted(peer: Peer, epoch: number): Promise<number> {
    return toNumber(at(await this.run(Op.accepted, [...peerFields(peer), number(epoch)]), 0));
  }

  /** Opens the packet of a message. Rejects with status `waiting` if the packet was kept for later. */
  async receive(delivery: Delivery, now: number): Promise<Received> {
    const parts = await this.run(Op.receive, [
      ...peerFields(delivery.from), delivery.conversationId, delivery.messageId, delivery.contentHash,
      delivery.packet, flag(delivery.knownAccount), number(now),
    ]);
    const received = {
      retention: toNumber(at(parts, 0)),
      new: toFlag(at(parts, 2)),
      generation: toNumber(at(parts, 3)),
      actions: toActions(at(parts, 4)),
    };
    return withOptional(received, 'capsule', optional(at(parts, 1)));
  }

  /** A packet that belongs to no message. */
  async receiveDetached(from: Peer, packet: Bytes, now: number): Promise<{notice: Notice; actions: Action[]; generation: number}> {
    const parts = await this.run(Op.receiveDetached, [...peerFields(from), packet, number(now)]);
    return {notice: toNotice(at(parts, 0), at(parts, 1)), actions: toActions(at(parts, 2)), generation: toNumber(at(parts, 3))};
  }

  /**
   * Processes the detached packets kept for a session, oldest first. Call it with `retry`
   * until neither brings anything: a step in a detached packet may be what later messages wait for.
   */
  async retryDetached(from: Peer, sid: Bytes, now: number): Promise<{notice: Notice; actions: Action[]}[]> {
    const parts = await this.run(Op.retryDetached, [...peerFields(from), sid, number(now)]);
    return unframe(at(parts, 0)).map(item => {
      const fields = unframe(item);
      return {notice: toNotice(at(fields, 0), at(fields, 1)), actions: toActions(at(fields, 2))};
    });
  }

  /** Sessions of a peer whose packets the core keeps waiting, by the first eight bytes of their identifier. */
  async waitingSessions(from: Peer, now: number): Promise<Bytes[]> {
    const parts = await this.run(Op.waitingSessions, [...peerFields(from), number(now)]);
    return unframe(at(parts, 0));
  }

  /** Tries the packets kept for a session again. `sid` is the first eight bytes of the packets. */
  async retry(from: Peer, sid: Bytes, now: number): Promise<Retried[]> {
    const parts = await this.run(Op.retry, [...peerFields(from), sid, number(now)]);
    return unframe(at(parts, 0)).map(item => {
      const fields = unframe(item);
      const retried = {
        conversationId: at(fields, 0),
        messageId: at(fields, 1),
        contentHash: at(fields, 2),
        retention: at(fields, 3)[0] ?? 0,
      };
      return withOptional(retried, 'capsule', optional(at(fields, 4)));
    });
  }

  /** Opens the object of a message whose packet has been received. */
  async read(object: Bytes, conversationId: Bytes, messageId: Bytes, from: Peer): Promise<Content> {
    const parts = await this.run(Op.read, [object, conversationId, messageId, ...peerFields(from)]);
    return {contentType: toNumber(at(parts, 0)), sentAt: toNumber(at(parts, 1)), body: at(parts, 2)};
  }

  /** Opens an object from history with its capsule. */
  async readHistory(object: Bytes, capsule: Bytes, conversationId: Bytes, messageId: Bytes, from: Peer): Promise<Content> {
    const parts = await this.run(Op.readHistory, [object, capsule, conversationId, messageId, ...peerFields(from)]);
    return {contentType: toNumber(at(parts, 0)), sentAt: toNumber(at(parts, 1)), body: at(parts, 2)};
  }

  /** The capsule of a message that arrived before this device had a history key. */
  async lateCapsule(conversationId: Bytes, messageId: Bytes, from: Peer): Promise<Bytes | undefined> {
    return optional(at(await this.run(Op.lateCapsule, [conversationId, messageId, ...peerFields(from)]), 0));
  }

  /** Erases the content key of a message once it has been shown and acknowledged. */
  async forget(conversationId: Bytes, messageId: Bytes, from: Peer): Promise<number> {
    return toNumber(at(await this.run(Op.forget, [conversationId, messageId, ...peerFields(from)]), 0));
  }

  /**
   * A packet whose message was deleted before it arrived: the session
   * advances and no key is kept. If the packet opens its session, the
   * session is set up as it would be with the message. A packet that has to
   * wait (its setup cannot be checked yet, or it needs a step) is kept, and
   * `retry` processes it later.
   */
  async receiveDeleted(from: Peer, contentHash: Bytes, packet: Bytes, now: number, knownAccount = true): Promise<{generation: number; actions: Action[]}> {
    const parts = await this.run(Op.receiveDeleted, [...peerFields(from), contentHash, packet, flag(knownAccount), number(now)]);
    return {generation: toNumber(at(parts, 0)), actions: toActions(at(parts, 1))};
  }

  /** On the new device: the code to show. Its secret stays in the core, for one offer and ten minutes. */
  async linkCode(now: number): Promise<Bytes> {
    return at(await this.run(Op.linkCode, [number(now)]), 0);
  }

  /** On an active device, after scanning the code and fetching the pending registration. */
  async linkOffer(code: Bytes, identityPublicKey: Bytes, setupKey: Published, now: number): Promise<{to: Peer; packet: Bytes; transcript: Bytes; generation: number}> {
    const parts = await this.run(Op.linkOffer, [code, identityPublicKey, setupKey.encoded, setupKey.signature, number(now)]);
    return {to: {accountId: at(parts, 0), deviceId: at(parts, 1)}, packet: at(parts, 2), transcript: at(parts, 3), generation: toNumber(at(parts, 4))};
  }

  /**
   * On the new device: accepts the offer. `digits` are the same six digits the
   * other device gets; showing them is optional.
   */
  async linkAccept(from: Peer, offer: Bytes, entries: readonly SignedEntry[], setupKey: Published, now: number): Promise<{packet: Bytes; digits: number; generation: number}> {
    const parts = await this.run(Op.linkAccept, [...peerFields(from), offer, entriesField(entries), setupKey.encoded, setupKey.signature, number(now)]);
    return {packet: at(parts, 0), digits: toNumber(at(parts, 1)), generation: toNumber(at(parts, 2))};
  }

  /** On the active device: checks the answer of the new device. Must succeed before `linkFinish`. */
  async linkDigits(from: Peer, answer: Bytes, code: Bytes, identityPublicKey: Bytes, offerTranscript: Bytes, now: number): Promise<number> {
    return toNumber(at(await this.run(Op.linkDigits, [...peerFields(from), answer, code, identityPublicKey, offerTranscript, number(now)]), 0));
  }

  /**
   * On the active device, after `linkDigits` succeeded. The packets, in order, give the new device the history key and
   * the contacts the user has verified.
   */
  async linkFinish(newDevice: Peer, identityPublicKey: Bytes, now: number): Promise<{entry: SignedEntry; packets: Bytes[]; generation: number}> {
    const parts = await this.run(Op.linkFinish, [...peerFields(newDevice), identityPublicKey, number(now)]);
    return {entry: {encoded: at(parts, 0), signature: at(parts, 1)}, packets: unframe(at(parts, 2)), generation: toNumber(at(parts, 3))};
  }

  /** Removes a device from this account. Rotate the history key afterwards. */
  async removeDevice(deviceId: Bytes, now: number): Promise<{entry: SignedEntry; generation: number}> {
    const parts = await this.run(Op.removeDevice, [deviceId, number(now)]);
    return {entry: {encoded: at(parts, 0), signature: at(parts, 1)}, generation: toNumber(at(parts, 2))};
  }

  async rotateHistory(): Promise<HistoryRotation> {
    const parts = await this.run(Op.rotateHistory, []);
    return {
      packets: toPackets(at(parts, 0)),
      newEpoch: toNumber(at(parts, 1)),
      check: at(parts, 2),
      link: at(parts, 3),
      generation: toNumber(at(parts, 4)),
    };
  }

  /** The service reports the account's history epoch and its check value. */
  async confirmHistory(epoch: number, check: Bytes, now: number): Promise<number> {
    return toNumber(at(await this.run(Op.confirmHistory, [number(epoch), check, number(now)]), 0));
  }

  /**
   * What to show on a contact's security screen: a code for the contact to
   * scan, and sixty digits that are the same on both phones. Both depend only
   * on how each account's device list began.
   */
  async verification(accountId: Bytes): Promise<{code: Bytes; digits: string; keysSince: number}> {
    const parts = await this.run(Op.verification, [accountId]);
    return {code: at(parts, 0), digits: fromUtf8(at(parts, 1)), keysSince: toNumber(at(parts, 2))};
  }

  /**
   * Checks the code scanned from a contact's screen and marks the contact as
   * verified. Rejects with `rejected`, and raises an alert, if the two phones
   * hold different device lists; with `input` if the code is not for this user.
   */
  async verifyScanned(code: Bytes): Promise<{accountId: Bytes; packets: Packet[]; generation: number}> {
    const parts = await this.run(Op.verifyScanned, [code]);
    return {accountId: at(parts, 0), packets: toPackets(at(parts, 1)), generation: toNumber(at(parts, 2))};
  }

  /**
   * Sets or removes the mark after the user compared the digits by eye. The
   * packets carry it to the user's other devices: upload them like any other.
   */
  async setVerified(accountId: Bytes, verified: boolean): Promise<{packets: Packet[]; generation: number}> {
    const parts = await this.run(Op.setVerified, [accountId, flag(verified)]);
    return {packets: toPackets(at(parts, 0)), generation: toNumber(at(parts, 1))};
  }

  /** The verified contacts as bytes, to keep where the user's other clients read them. */
  async exportVerified(): Promise<Bytes> {
    return at(await this.run(Op.exportVerified, []), 0);
  }

  /** Takes verified contacts from storage that only the user can write. */
  async importVerified(marks: Bytes): Promise<number> {
    return toNumber(at(await this.run(Op.importVerified, [marks]), 0));
  }

  /**
   * Empties the account on this device's side: a new history key with no way
   * back. Give the service `newEpoch` and `check`, and upload the packets.
   */
  async emptyAccount(): Promise<{packets: Packet[]; newEpoch: number; check: Bytes; generation: number}> {
    const parts = await this.run(Op.emptyAccount, []);
    return {packets: toPackets(at(parts, 0)), newEpoch: toNumber(at(parts, 1)), check: at(parts, 2), generation: toNumber(at(parts, 3))};
  }

  /**
   * On every device, when it learns that the account was emptied: erases its
   * records of messages and the earlier history keys. Rejects with `waiting`
   * until the new history key has arrived; call it again then.
   */
  async accountEmptied(epoch: number, check: Bytes, now: number): Promise<number> {
    return toNumber(at(await this.run(Op.accountEmptied, [number(epoch), check, number(now)]), 0));
  }

  /** Whether a contact is verified. False again once the contact has started from zero. */
  /**
   * Proof for the service that this device holds its identity key: a
   * signature, under a purpose used for nothing else, over a value the
   * service names. The service checks it with `verifySignature` and the
   * purpose `SERVICE_PROOF_PURPOSE` against the identity key in the device
   * list.
   */
  async proveDevice(challenge: Bytes): Promise<{signature: Bytes; identityPublicKey: Bytes}> {
    const parts = await this.run(Op.proveDevice, [challenge]);
    return {signature: at(parts, 0), identityPublicKey: at(parts, 1)};
  }

  async isVerified(accountId: Bytes): Promise<boolean> {
    return toFlag(at(await this.run(Op.isVerified, [accountId]), 0));
  }

  /** Why sending is stopped, if it is. */
  async alerted(): Promise<Bytes | undefined> {
    return optional(at(await this.run(Op.alerted, []), 0));
  }

  async clearAlert(): Promise<number> {
    return toNumber(at(await this.run(Op.clearAlert, []), 0));
  }

  /** After a restore: forgets the sending sessions and returns the devices to create new ones with. */
  async recoverFromRestore(): Promise<Peer[]> {
    return toPeers(at(await this.run(Op.recoverFromRestore, []), 0));
  }

  /** The daily check that the log records this account's list as this device holds it. */
  async checkOwnAccount(proof: AccountProof): Promise<void> {
    await this.run(Op.checkOwnAccount, [proofField(proof)]);
  }

  /** Asks a peer for a new session. Resolves with nothing if it was asked less than an hour ago. */
  async askForSession(peer: Peer, sid: Bytes, now: number): Promise<Bytes | undefined> {
    return optional(at(await this.run(Op.askForSession, [...peerFields(peer), sid, number(now)]), 0));
  }

  /** Encrypts an attachment. `fileId`, `salt` and `fileKey` are fresh random bytes (16, 32, 32). */
  async encryptFile(data: Bytes, fileId: Bytes, salt: Bytes, fileKey: Bytes): Promise<EncryptedFile> {
    const parts = await this.run(Op.fileEncrypt, [data, fileId, salt, fileKey]);
    return {header: at(parts, 0), commitment: at(parts, 1), chunks: unframe(at(parts, 2)), chunkList: at(parts, 3), fileHash: at(parts, 4)};
  }

  async decryptFile(fileKey: Bytes, file: EncryptedFile): Promise<Bytes> {
    return at(await this.run(Op.fileDecrypt, [fileKey, file.header, file.commitment, frame(file.chunks), file.chunkList, file.fileHash]), 0);
  }
}
