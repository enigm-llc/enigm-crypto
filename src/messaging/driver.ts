import {AcceptanceJournal} from './acceptance-journal.js';
import {RetryJournal} from './retry-journal.js';
import {admit, effectiveReceiveBudget, ReceiveDeferred, type ReceiveBudget, type ReceiveLimits} from './receive-budget.js';
import {decodeBase64, encodeBase64} from "../core/base64.js";
import {encodeUtf8} from '../core/utf8.js';
import {EcPqaiError} from './bridge.js';
import type {MessagingClient} from './client.js';
import {rootSetId} from './root-set.js';
import type {Accepted, QueueItem, ServiceClient} from './service.js';
import type {Action, Content, ListChange, Membership, MembershipChange, MembershipObservation, Notice, Peer, SignedEntry} from './types.js';
import {type Bytes, frame, number, toNumber, unframe} from './wire.js';

/** What the application gives the driver: time, a little storage, its root keys, and where events go. */
export interface DriverOptions {
  now(): number;
  /** The five root public keys compiled into the application, in order. */
  readonly roots: readonly Bytes[];
  /**
   * Writes the store's generation next to the storage key. The driver awaits
   * it before anything a call produced leaves the device.
   */
  saveGeneration(generation: number): Promise<void>;
  /** Durable per-device driver state, including an unfinished removal and its encrypted history packets. */
  load(name: string): Promise<string | undefined>;
  save(name: string, value: string): Promise<void>;
  /** Measured limits shared by all queue routes and retries on this device. */
  readonly receiveBudget?: ReceiveBudget;
  /** Fetch service ceilings before each pump. Requires a local 60-second window. */
  readonly useServiceReceiveLimits?: boolean;
  /** @deprecated Account verification is determined by the core. */
  knows?(accountId: Bytes): Promise<boolean>;
  /** A message arrived and was opened. */
  onMessage(message: {conversationId: Bytes; messageId: Bytes; from: Peer; content: Content; late: boolean}): Promise<void>;
  /** A message was deleted by its sender before it reached this device. */
  onDeleted?(message: {conversationId: Bytes; messageId: Bytes; from: Peer}): Promise<void>;
  /** The device list of an account changed: a device added or removed, or the account started again. */
  onListChange?(accountId: Bytes, change: ListChange): Promise<void>;
  /** A packet that carries no message was processed: a history key, verified marks, a dropped session. */
  onNotice?(from: Peer, notice: Notice): Promise<void>;
  /** The core found something the user must decide about. Sending stays blocked until `clearAlert`. */
  onAlert?(reason: Bytes): Promise<void>;
  /** The account was emptied from another device or from the console: drop what this device shows. */
  onEmptied?(): Promise<void>;
  /**
   * Two members were shown different membership chains of this conversation.
   * The core sends nothing to it any more; tell the user.
   */
  onMembershipFork?(conversationId: Bytes): Promise<void>;
}

// Preserve the callable method on the public 1.0.1 type. New hosts may omit it.
export interface DriverHost extends DriverOptions {
  /** @deprecated The core verifies accounts independently of this hint. */
  knows(accountId: Bytes): Promise<boolean>;
}

const hex = (bytes: Bytes): string => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
const samePeer = (left: Peer, right: Peer): boolean => hex(left.accountId) === hex(right.accountId) && hex(left.deviceId) === hex(right.deviceId);
const statusOf = (error: unknown): string | undefined => (error instanceof EcPqaiError ? error.status : undefined);
/** The service answered with this HTTP-like status, as the application's request function reports it. */
// Entries of a membership chain asked for at once, and the most a chain fetched by a
// client may hold.
export const MEMBERSHIP_PAGE = 100;
export const MEMBERSHIP_ENTRIES_MAX = 10_000;
// Queue items asked for at once. A service gives the full page when it holds that many.
export const QUEUE_PAGE = 200;
const answered = (error: unknown, status: number): boolean => (error as {status?: unknown} | null)?.status === status;

/** What a device signs so that the service ties its signed-in session to it. Give it to `proveDevice`. */
export function bindingChallenge(accountId: Bytes, deviceRowId: string, deviceId: Bytes, time: number): Bytes {
  const row = encodeUtf8(deviceRowId);
  const label = encodeUtf8('EC-PQAI v1 device binding');
  return frame([label, accountId, row, deviceId, number(time)]);
}

/**
 * Runs the protocol for one device: keeps the policy and the checkpoint
 * current, learns accounts from the transparency log, sends, empties the
 * queue and does the regular upkeep, in the order the contracts ask for.
 * It holds no key; it moves bytes between the core and the service.
 *
 * Call one method at a time. Nothing here is tied to a screen: run `pump`
 * on start, on a push and on a timer, and `maintain` daily and after the
 * queue is empty.
 */
export class MessagingDriver {
  private policy: Bytes | undefined;
  private readonly journal: RetryJournal;
  private readonly reports: AcceptanceJournal;

  constructor(
    private readonly client: MessagingClient,
    private readonly api: ServiceClient,
    private readonly self: Peer,
    private readonly host: DriverOptions,
  ) {
    this.journal = new RetryJournal(host);
    this.reports = new AcceptanceJournal(host);
  }

  private async held(name: string): Promise<number> {
    return Number((await this.host.load(name)) ?? '0');
  }

  /** The policy and the newest checkpoint. Cheap when nothing changed. */
  async refresh(): Promise<void> {
    const state = await this.client.state();
    if (state.restored) throw new Error('Recover the restored store before refreshing.');
    await this.host.saveGeneration(state.generation);
    const now = this.host.now();
    const policy = await this.api.policy(rootSetId(this.host.roots));
    if (!this.policy || hex(this.policy) !== hex(policy)) {
      await this.host.saveGeneration(await this.client.usePolicy(policy, this.host.roots, now));
      this.policy = policy;
    }
    const size = state.checkpointSize;
    const checkpoint = await this.api.checkpoint();
    // The core authenticates the canonical decimal on the second line of this note.
    const start = checkpoint.note.indexOf(10) + 1;
    const end = checkpoint.note.indexOf(10, start);
    if (!Number.isSafeInteger(checkpoint.size) || checkpoint.size < 0 || !start || end < start ||
        end - start > 16 || String.fromCodePoint(...checkpoint.note.subarray(start, end)) !== String(checkpoint.size)) {
      throw new Error('Inconsistent checkpoint size.');
    }
    if (checkpoint.size > size) {
      const generation = await this.client.useCheckpoint(checkpoint.note, await this.api.consistency(size, checkpoint.size), now);
      await this.host.saveGeneration(generation);
    }
  }

  /**
   * Learns an account from the log: its device list with the proof, then the
   * keys of its devices. Returns the devices to write to, or nothing if the
   * log does not cover the account yet.
   */
  async learn(accountId: Bytes): Promise<Peer[] | undefined> {
    // The proof is made under the checkpoint the service holds; this device must hold the same one.
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await this.refresh();
      // An account the service does not have yet is the same as one the log does not cover yet.
      const proved = await this.api.accountProof(accountId).catch(error => {
        if (answered(error, 404)) return undefined;
        throw error;
      });
      if (!proved) return undefined;
      if (proved.size !== (await this.client.state()).checkpointSize) continue;
      const {entries} = await this.api.deviceList(accountId, 0, proved.seq + 1);
      const change = await this.client.acceptList(accountId, entries, proved.proof);
      await this.host.saveGeneration(change.generation);
      if (change.newEra || change.added.length || change.removed.length) await this.host.onListChange?.(accountId, change);
      const peers = await this.client.recipients([accountId]);
      for (const peer of peers) await this.fetchKeys(peer);
      return peers;
    }
    return undefined;
  }

  private async fetchKeys(peer: Peer): Promise<void> {
    try {
      const keys = await this.api.publishedKeys(peer);
      if (keys.setupKey || keys.receiveKey) await this.host.saveGeneration(await this.client.acceptKeys(peer, keys, this.host.now()));
    } catch (error) {
      // A device that is no longer served has no keys; the list will say so at the next checkpoint.
      if (!answered(error, 404)) throw error;
    }
  }

  /** Sessions with these devices, ahead of need. Run it on a schedule for the devices of contacts. */
  async prepare(peers: readonly Peer[]): Promise<void> {
    for (const peer of peers) {
      if (samePeer(peer, this.self)) continue;
      await this.host.saveGeneration(await this.client.prepareSession(peer, this.host.now()));
    }
  }

  /** Sends a message to these accounts and returns its identifier. `kept` false for content that must not stay in history. */
  async send(conversationId: Bytes, accounts: readonly Bytes[], content: Content, kept = true): Promise<Bytes> {
    const sent = await this.client.send(conversationId, accounts, content, this.host.now(), kept);
    await this.host.saveGeneration(sent.generation);
    await this.api.putObject(sent.object, accounts);
    if (sent.packets.length) await this.api.putPackets(sent.messageId, sent.packets);
    if (sent.capsule) await this.api.putCapsule(sent.messageId, sent.capsule);
    if (sent.missing.length) {
      // Devices without a session yet: make the sessions, then send them their packets.
      for (const peer of sent.missing) await this.fetchKeys(peer);
      await this.prepare(sent.missing);
      const rest = await this.client.sendRemaining(conversationId, sent.messageId, sent.missing);
      await this.host.saveGeneration(rest.generation);
      if (rest.packets.length) await this.api.putPackets(sent.messageId, rest.packets);
    }
    return sent.messageId;
  }

  /**
   * Brings the membership chain of a conversation up to date (section 8.7):
   * fetches the entries this device lacks, learns the device lists of signers
   * it does not know yet, and accepts them. Returns the chain held, or nothing
   * for a conversation that has none.
   */
  async syncMembership(conversationId: Bytes): Promise<Membership | undefined> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const held = await this.client.membership(conversationId);
      const entries = await this.membershipAfter(conversationId, held ? held.seq + 1 : 0);
      if (!entries.length) return held;
      let accepted;
      try {
        accepted = await this.client.acceptMembership(conversationId, entries, this.host.now());
      } catch (error) {
        if ((await this.client.membership(conversationId))?.forked) await this.host.onMembershipFork?.(conversationId);
        throw error;
      }
      await this.host.saveGeneration(accepted.generation);
      if (accepted.seq !== undefined) return this.client.membership(conversationId);
      await this.act(accepted.actions);
    }
    throw new Error('The membership chain could not be verified yet.');
  }

  // Every entry from `fromSeq`, in pages. They are accepted together: an entry signed by a
  // device that has since been removed counts only with a later administrator's entry in the
  // same acceptance (section 8.7), which may be on the next page.
  private async membershipAfter(conversationId: Bytes, fromSeq: number): Promise<SignedEntry[]> {
    const entries: SignedEntry[] = [];
    for (;;) {
      const page = await this.api.membershipEntries(conversationId, fromSeq + entries.length, MEMBERSHIP_PAGE);
      // A page longer than asked for is refused before it is kept.
      if (page.length > MEMBERSHIP_PAGE) throw new Error('The service returned more membership entries than asked for.');
      entries.push(...page);
      if (entries.length > MEMBERSHIP_ENTRIES_MAX) throw new Error('The membership chain is longer than this client accepts.');
      if (page.length < MEMBERSHIP_PAGE) return entries;
    }
  }

  /**
   * Signs a change of a conversation's membership, appends it and accepts it.
   * Starting a conversation, the first change adds this account as an
   * administrator. If another administrator wrote first, the chain is
   * fetched again and the change signed again on top of it.
   */
  async changeMembership(conversationId: Bytes, changes: readonly MembershipChange[]): Promise<Membership> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await this.syncMembership(conversationId);
      const entry = await this.client.signMembership(conversationId, changes, this.host.now());
      try {
        await this.api.appendMembership(conversationId, entry);
      } catch (error) {
        if (answered(error, 409)) continue;
        throw error;
      }
      const accepted = await this.client.acceptMembership(conversationId, [entry], this.host.now());
      await this.host.saveGeneration(accepted.generation);
      const held = accepted.seq === undefined ? await this.syncMembership(conversationId) : await this.client.membership(conversationId);
      if (held) return held;
    }
    throw new Error('The membership of the conversation kept changing; try again.');
  }

  /**
   * Compares what a member says it holds with this device's chain, fetching
   * what this device lacks. A fork stops sending to the conversation.
   */
  async observeMembership(conversationId: Bytes, seq: number, head: Bytes): Promise<MembershipObservation> {
    let observation = await this.client.observeMembership(conversationId, seq, head);
    if (observation === 'behind') {
      await this.syncMembership(conversationId);
      observation = await this.client.observeMembership(conversationId, seq, head);
    }
    if (observation === 'fork') await this.host.onMembershipFork?.(conversationId);
    return observation;
  }

  private async act(actions: readonly Action[]): Promise<void> {
    for (const action of actions) {
      if (action.kind === 'fetch-list') await this.learn(action.accountId);
      else if (action.kind === 'fetch-keys') await this.fetchKeys(action.peer);
      else await this.host.onAlert?.(action.reason);
    }
  }

  private async open(item: {conversationId: Bytes; messageId: Bytes; from: Peer}, late: boolean, object?: Bytes): Promise<void> {
    const content = await this.client.read(object ?? await this.api.object(item.messageId), item.conversationId, item.messageId, item.from);
    await this.host.onMessage({...item, content, late});
  }

  /** Tries the packets the core keeps for a peer: it knows them across restarts, this driver does not. */
  private async retry(from: Peer, remaining?: readonly Bytes[]): Promise<void> {
    const sessions = remaining ?? await this.client.waitingSessions(from, this.host.now());
    for (const [index, sid] of sessions.entries()) {
      try {
        await this.retrySession(from, sid);
      } catch (error) {
        if (error instanceof ReceiveDeferred) {
          // Resume at this session. Revisiting earlier blocked sessions could consume
          // every new window before later sessions get a turn.
          await this.journal.update(from, sessions.slice(index));
        }
        throw error;
      }
    }
  }

  // Only a permanent rejection from the core can retire a stale session.
  // Storage, callbacks and transport errors must propagate and preserve the journal.
  private async retryCore<T>(run: () => Promise<T>): Promise<T | undefined> {
    try {
      return await run();
    } catch (error) {
      const status = statusOf(error);
      if (status !== 'input' && status !== 'rejected') throw error;
      return undefined;
    }
  }

  private async retrySession(from: Peer, sid: Bytes): Promise<void> {
    // A detached packet may carry the step later messages wait for, and the reverse: go on
    // until neither brings anything.
    for (;;) {
      await admit(this.host, from, this.serviceLimits);
      const retried = await this.retryCore(() => this.client.retry(from, sid, this.host.now()));
      if (!retried) return;
      await this.host.saveGeneration((await this.client.state()).generation);
      for (const message of retried) {
        // The packet was acknowledged when it was kept; its capsule goes up now.
        if (message.capsule) await this.api.putCapsule(message.messageId, message.capsule);
        await this.open({conversationId: message.conversationId, messageId: message.messageId, from}, true);
      }
      const processed = await this.retryCore(() => this.client.retryDetached(from, sid, this.host.now()));
      if (!processed) return;
      await this.host.saveGeneration((await this.client.state()).generation);
      for (const {notice, actions} of processed) {
        await this.host.onNotice?.(from, notice);
        await this.act(actions);
      }
      if (!retried.length && !processed.length) break;
    }
  }

  private async take(item: QueueItem): Promise<void> {
    const now = this.host.now();
    if (!item.messageId || !item.conversationId || !item.contentHash) {
      const received = await this.client.receiveDetached(item.from, item.packet, now);
      await this.host.saveGeneration(received.generation);
      await this.api.acknowledge(item.reference);
      await this.host.onNotice?.(item.from, received.notice);
      await this.act(received.actions);
      return;
    }
    const message = {conversationId: item.conversationId, messageId: item.messageId, from: item.from};
    const known = false; // Never grant an exemption through the legacy wire hint.
    if (item.deleted) {
      const received = await this.client.receiveDeleted(item.from, item.contentHash, item.packet, now, known);
      await this.host.saveGeneration(received.generation);
      await this.api.acknowledge(item.reference);
      await this.host.onDeleted?.(message);
      await this.act(received.actions);
      return;
    }
    const received = await this.client.receive({...message, contentHash: item.contentHash, packet: item.packet, knownAccount: known}, now);
    await this.host.saveGeneration(received.generation);
    // Two independent requests at once: the service records the acknowledgement while the
    // object comes. Both settle before anything goes on, and then the order is the serial one:
    // a failed acknowledgement stops everything; once the packet left the queue, what the core
    // asked for happens before the object is looked at, so a failed object never drops it.
    const [acknowledged, fetched] = await Promise.allSettled([
      this.api.acknowledge(item.reference, received.capsule),
      this.api.object(item.messageId),
    ]);
    if (acknowledged.status === 'rejected') throw acknowledged.reason;
    await this.act(received.actions);
    if (fetched.status === 'rejected') throw fetched.reason;
    await this.open(message, false, fetched.value);
    await this.retry(item.from);
  }

  private serviceLimits: ReceiveLimits | undefined;

  private earlier(previous: ReceiveDeferred | undefined, error: unknown): ReceiveDeferred {
    if (!(error instanceof ReceiveDeferred)) throw error;
    return previous && previous.retryAt <= error.retryAt ? previous : error;
  }

  private async resumeDeferredRetry(): Promise<ReceiveDeferred | undefined> {
    let deferred: ReceiveDeferred | undefined;
    for (const {peer, sessions} of await this.journal.load()) {
      try {
        await this.retry(peer, sessions);
        await this.journal.update(peer, []);
      } catch (error) {
        deferred = this.earlier(deferred, error);
      }
    }
    return deferred;
  }

  private async processPage(items: QueueItem[], deferred?: ReceiveDeferred): Promise<number> {
    let taken = 0;
    for (const item of items) {
      if (!this.journal.canTake(item.from)) continue;
      try {
        await admit(this.host, item.from, this.serviceLimits);
        await this.takeQueued(item);
        taken += 1;
      } catch (error) {
        deferred = this.earlier(deferred, error);
      }
    }
    if (deferred) throw deferred;
    return taken;
  }

  /**
   * Empties the queue of this device. Returns how many items it took. It stops at a short
   * page: what arrives later waits for the next pump, on a push or a timer.
   */
  async pump(): Promise<number> {
    this.serviceLimits = this.host.useServiceReceiveLimits ? await this.api.receiveLimits() : undefined;
    effectiveReceiveBudget(this.host.receiveBudget, this.serviceLimits);
    // The reports are asked for while the queue is worked on and kept in the journal as soon as
    // they arrive, since the service hands each one over once. The core records them after the
    // queue, also when it stopped; those it could not record wait for the next pump. Reports the
    // journal could not keep are recorded from memory in this pump, and the failure is reported:
    // between the service handing them over and that write they exist only here.
    let unkept: readonly Accepted[] = [];
    const kept = this.api.acceptances().then(async reports => {
      try {
        await this.reports.add(reports);
      } catch (error) {
        unkept = reports;
        throw error;
      }
    });
    kept.catch(() => undefined);
    const errors: unknown[] = [];
    let taken = 0;
    try {
      taken = await this.drain();
    } catch (error) {
      errors.push(error);
    }
    try {
      await kept;
    } catch (error) {
      errors.push(error);
    }
    try {
      await this.reports.record(report => this.recordAcceptance(report));
    } catch (error) {
      errors.push(error);
    }
    // Each on its own: these exist nowhere else.
    for (const report of unkept) {
      try {
        await this.recordAcceptance(report);
      } catch (error) {
        errors.push(error);
      }
    }
    const [first, ...others] = errors;
    if (!errors.length) return taken;
    if (!others.length) throw first;
    const rest = others.length === 1 ? others[0] : new AggregateError(others, 'The acceptance reports stopped for more than one reason.');
    // A deferral stays a ReceiveDeferred, which the host schedules on; the rest is its cause.
    if (first instanceof ReceiveDeferred) throw new ReceiveDeferred(first.retryAt, {cause: rest});
    throw new AggregateError(errors, 'The pump stopped for more than one reason.');
  }

  private async drain(): Promise<number> {
    const deferred = await this.resumeDeferredRetry();
    let taken = 0;
    for (;;) {
      const items = await this.api.queue(0, QUEUE_PAGE);
      taken += await this.processPage(items, deferred);
      if (items.length < QUEUE_PAGE) return taken;
    }
  }

  private async recordAcceptance(report: Accepted): Promise<void> {
    try {
      await this.host.saveGeneration(await this.client.accepted(report.device, report.epoch));
    } catch (error) {
      // Final: 'input', a report the core cannot read, or an unreadable session record that only a
      // new session (with a new epoch) replaces; 'state' from an open client, no session to that
      // device any more. Either way there is nothing to record, now or later, and the report
      // leaves the journal like a packet that never verifies. A client that is not open also
      // answers 'state': that is checked, and the report then stays for the next pump.
      const status = statusOf(error);
      if (status === 'input') return;
      if (status !== 'state') throw error;
      await this.client.state().catch(() => { throw error; });
    }
  }

  private async takeQueued(item: QueueItem): Promise<void> {
    try {
      await this.take(item);
    } catch (error) {
      const status = statusOf(error);
      if (status === 'waiting') {
        // Persist the store generation before the service drops its copy of the packet.
        await this.host.saveGeneration((await this.client.state()).generation);
        await this.api.acknowledge(item.reference);
        // A deleted message is gone whatever its packet waits for: the host hears of it now.
        if (item.deleted && item.conversationId && item.messageId) {
          await this.host.onDeleted?.({conversationId: item.conversationId, messageId: item.messageId, from: item.from});
        }
        await this.learn(item.from.accountId);
        await this.retry(item.from);
      } else if (status === 'rejected' || status === 'input') {
        // It does not verify and never will: it leaves the queue.
        await this.api.acknowledge(item.reference);
      } else {
        throw error;
      }
    }
  }

  /** Moves the account's history key on: after removing a device, and when `maintain` says it is due. */
  async rotateHistory(): Promise<void> {
    const rotation = await this.client.rotateHistory();
    await this.host.saveGeneration(rotation.generation);
    await this.api.rotateHistory(rotation.newEpoch - 1, rotation.check, rotation.link);
    if (rotation.packets.length) await this.api.putDetached(rotation.packets);
    await this.confirmHistory();
  }

  private async confirmHistory(): Promise<void> {
    const history = await this.api.history();
    if (history.check) await this.host.saveGeneration(await this.client.confirmHistory(history.epoch, history.check, this.host.now()));
  }

  /**
   * The regular upkeep: publish the keys that are due, rotate the history
   * key, sign out devices that were removed from the console, notice that
   * the account was emptied elsewhere. `queueEmpty` is whether `pump` has
   * just emptied the queue.
   */
  async maintain(queueEmpty: boolean): Promise<void> {
    const due = await this.client.maintenance(this.host.now(), queueEmpty);
    await this.host.saveGeneration(due.generation);
    if (due.setupKey) await this.api.publishKey('setup', due.setupKey);
    if (due.receiveKey) await this.api.publishKey('receive', due.receiveKey);
    if (due.policyExpired) await this.refresh();

    await this.finishRemovals(due.rotateHistory);

    const emptied = await this.api.emptiedAt();
    if (emptied !== undefined && emptied > (await this.held('emptied'))) {
      const history = await this.api.history();
      if (history.check) {
        await this.host.saveGeneration(await this.client.accountEmptied(history.epoch, history.check, this.host.now()));
        await this.host.save('emptied', String(emptied));
        await this.host.onEmptied?.();
      }
    }
  }

  private async finishRemovals(rotateHistory: boolean): Promise<void> {
    const journal = await this.host.load('removing-device');
    const pending = journal?.split(':', 1)[0];
    if (pending && !/^[a-f0-9]{32}$/.test(pending)) throw new Error('Invalid pending device removal.');
    const removals = new Set((await this.api.pendingRemovals()).map(hex));
    if (pending && journal) await this.finishRemoval(pending, journal.slice(pending.length + 1));
    for (const id of removals) {
      if (id === pending) continue;
      await this.host.save('removing-device', id);
      await this.finishRemoval(id);
    }
    if (!pending && !removals.size && rotateHistory) await this.rotateHistory();
  }

  private async finishRemoval(id: string, rotationRecord = ''): Promise<void> {
    if (!rotationRecord) {
      await this.publishRemoval(id);
      // Rotate from the epoch the service holds. A rotation another device made in between is
      // confirmed first (its key arrives on a session); rotating before that would replace the
      // key it is waiting for. Until it can be confirmed, the removal waits.
      await this.confirmHistory();
      const rotation = await this.client.rotateHistory();
      await this.host.saveGeneration(rotation.generation);
      rotationRecord = encodeBase64(frame([
        number(rotation.newEpoch), rotation.check, rotation.link,
        ...rotation.packets.map(({to, packet}) => frame([to.accountId, to.deviceId, packet])),
      ]));
      await this.host.save('removing-device', id + ':' + rotationRecord);
    }
    const [epoch, check, link, ...encodedPackets] = unframe(decodeBase64(rotationRecord));
    if (!epoch || !check || !link) throw new Error('Incomplete removal rotation.');
    const newEpoch = toNumber(epoch);
    let history = await this.api.history();
    if (history.epoch === newEpoch - 1) {
      await this.api.rotateHistory(history.epoch, check, link);
      history = await this.api.history();
    }
    if (history.epoch !== newEpoch || !history.check || hex(history.check) !== hex(check)) {
      // Another device rotated first, so this rotation can never be published. Keep the removal
      // and drop the rotation: the next run rotates again on top of the service's epoch, so a
      // device removed before the other rotation cannot follow the history past this one.
      if (history.epoch >= newEpoch) await this.host.save('removing-device', id);
      throw new Error('Pending removal rotation differs from service history.');
    }
    const packets = encodedPackets.map(item => {
      const [accountId, deviceId, packet] = unframe(item);
      if (!accountId || !deviceId || !packet) throw new Error('Incomplete removal packet.');
      return {to: {accountId, deviceId}, packet};
    });
    if (packets.length) await this.api.putDetached(packets);
    await this.host.saveGeneration(await this.client.confirmHistory(history.epoch, history.check, this.host.now()));
    await this.host.save('removing-device', '');
  }

  private async publishRemoval(id: string): Promise<void> {
    const bytes = Uint8Array.from(id.match(/../g)!, pair => Number.parseInt(pair, 16));
    const {entry, generation} = await this.client.removeDevice(bytes, this.host.now());
    await this.host.saveGeneration(generation);
    try {
      await this.api.appendEntry(entry);
    } catch (error) {
      const remote = await this.api.deviceList(this.self.accountId);
      if (!remote.entries.some(item => hex(item.encoded) === hex(entry.encoded) && hex(item.signature) === hex(entry.signature))) throw error;
    }
  }

  /** Empties the account from this device: everything it holds of its communications goes, devices and keys stay. */
  async emptyAccount(): Promise<void> {
    await this.api.emptyAccount();
    const emptied = await this.client.emptyAccount();
    await this.host.saveGeneration(emptied.generation);
    await this.api.rotateHistory(emptied.newEpoch - 1, emptied.check);
    if (emptied.packets.length) await this.api.putDetached(emptied.packets);
    await this.host.saveGeneration(await this.client.accountEmptied(emptied.newEpoch, emptied.check, this.host.now()));
    const time = await this.api.emptiedAt();
    if (time !== undefined) await this.host.save('emptied', String(time));
  }

  /** Ties this device to the signed-in session, by showing the service that it holds its identity key. */
  async bind(deviceRowId: string): Promise<void> {
    const time = this.host.now();
    const proof = await this.client.proveDevice(bindingChallenge(this.self.accountId, deviceRowId, this.self.deviceId, time));
    await this.api.bindDevice(this.self.deviceId, time, proof.signature);
  }
}

