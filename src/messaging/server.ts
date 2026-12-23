import type {Bridge} from './bridge.js';
import type {AccountProof} from './types.js';
import {type Bytes, Op, chunks, concat, frame, fromUtf8, number, toNumber, unframe, utf8} from './wire.js';

function at(parts: readonly Bytes[], index: number): Bytes {
  const part = parts[index];
  if (part === undefined) throw new RangeError('the core returned fewer fields than expected');
  return part;
}

/** A key of a witness: the C2SP signature type (4 Ed25519, 6 ML-DSA-44) and the key. */
export interface WitnessKey {
  readonly type: number;
  readonly key: Bytes;
}

export interface PolicyWitness extends WitnessKey {
  readonly name: string;
  /** Witnesses run by one organisation share this number and count once. */
  readonly operator: number;
}

export interface PolicyFields {
  readonly serial: number;
  readonly issued: number;
  readonly expires: number;
  readonly writeSuites: readonly number[];
  readonly readSuites: readonly number[];
  readonly minProtocolVersion: number;
  /** 0 if deep steps are not required. */
  readonly deepStepDays: number;
  readonly logKeys: readonly {origin: string; key: Bytes; notBefore: number; notAfter: number}[];
  readonly witnesses: readonly PolicyWitness[];
  /** Operators that must have cosigned. */
  readonly quorum: number;
  /** Of those, how many with ML-DSA-44. */
  readonly quorumPostQuantum: number;
  /** Of those, how many with both kinds. */
  readonly quorumBoth: number;
}

/** Where an account's device list stands, as the log records it. */
export interface AccountEntry {
  readonly accountId: Bytes;
  readonly era: number;
  readonly seq: number;
  /** Hash of the last entry applied. */
  readonly entryHash: Bytes;
  /** Hash of the first entry of the era. */
  readonly firstEntryHash: Bytes;
}

/**
 * What the service needs to run the key transparency log: the hashes of the
 * leaves and of the account map, proofs, signed checkpoints, and the answers
 * of witnesses. It works on whole lists of leaves; a service with a large log
 * keeps the inner nodes itself and uses this to produce and check the hashes.
 */
export class LogOperator {
  constructor(private readonly bridge: Bridge) {}

  private async run(operation: number, fields: readonly Bytes[]): Promise<Bytes[]> {
    return unframe(await this.bridge.call(operation, frame(fields)));
  }

  /** The key of an account in the map, the event that goes in the leaf, and the map value. */
  async hashes(entry: AccountEntry): Promise<{tag: Bytes; event: Bytes; value: Bytes}> {
    const parts = await this.run(Op.logHashes, [entry.accountId, number(entry.era), number(entry.seq), entry.entryHash, entry.firstEntryHash]);
    return {tag: at(parts, 0), event: at(parts, 1), value: at(parts, 2)};
  }

  /** The hash of the leaf for an event, with the root of the map after it. */
  async leaf(event: Bytes, mapRoot: Bytes): Promise<Bytes> {
    return at(await this.run(Op.logLeaf, [event, mapRoot]), 0);
  }

  async treeRoot(leaves: readonly Bytes[]): Promise<Bytes> {
    return at(await this.run(Op.logTreeRoot, [concat(leaves)]), 0);
  }

  async inclusionProof(index: number, leaves: readonly Bytes[]): Promise<Bytes[]> {
    return chunks(at(await this.run(Op.logInclusionProof, [number(index), concat(leaves)]), 0), 32);
  }

  async consistencyProof(oldSize: number, leaves: readonly Bytes[]): Promise<Bytes[]> {
    return chunks(at(await this.run(Op.logConsistencyProof, [number(oldSize), concat(leaves)]), 0), 32);
  }

  /**
   * The hash of an inner node of the log tree, from its two children. With
   * `mapNode` it lets a service keep the tree and the map in its database
   * and change only one path per event, instead of passing every leaf.
   */
  async nodeHash(left: Bytes, right: Bytes): Promise<Bytes> {
    return at(await this.run(Op.logNodeHash, [left, right]), 0);
  }

  /**
   * The hash of a node of the account map and the priority of its key. The
   * map is the treap of its keys: a search tree by key in which every node
   * has a higher priority than its children. An absent child is `undefined`.
   */
  async mapNode(key: Bytes, value: Bytes, left?: Bytes, right?: Bytes): Promise<{hash: Bytes; priority: Bytes}> {
    const parts = await this.run(Op.logMapNode, [key, value, left ?? new Uint8Array(), right ?? new Uint8Array()]);
    return {hash: at(parts, 0), priority: at(parts, 1)};
  }

  /** `entries` are the keys and values of the map, sorted by key. */
  async mapRoot(entries: readonly {tag: Bytes; value: Bytes}[]): Promise<Bytes> {
    return at(await this.run(Op.logMapRoot, [concat(entries.flatMap(entry => [entry.tag, entry.value]))]), 0);
  }

  /** The proof a client needs for an account, against the last leaf of the tree. */
  async accountProof(entries: readonly {tag: Bytes; value: Bytes}[], tag: Bytes, lastEvent: Bytes, leaves: readonly Bytes[]): Promise<AccountProof> {
    const flat = concat(entries.flatMap(entry => [entry.tag, entry.value]));
    const map = await this.run(Op.logMapProof, [flat, tag]);
    const ancestors = unframe(at(map, 3)).map(item => {
      const parts = unframe(item);
      return {key: at(parts, 0), value: at(parts, 1), sibling: at(parts, 2), right: at(parts, 3)[0] === 1};
    });
    return {
      lastEvent,
      mapRoot: await this.mapRoot(entries),
      inclusion: await this.inclusionProof(leaves.length - 1, leaves),
      value: at(map, 0),
      left: at(map, 1),
      right: at(map, 2),
      ancestors,
    };
  }

  /**
   * Signs a checkpoint as the log. `seeds` are the 64 secret bytes of the
   * log's identity key, `randomness` 32 fresh ones. Returns the note with the
   * log's two signatures, the verifier key to give to witnesses, and the
   * public key that goes into the policy.
   */
  async signCheckpoint(seeds: Bytes, origin: string, size: number, root: Bytes, randomness: Bytes): Promise<{note: string; vkey: string; publicKey: Bytes}> {
    const parts = await this.run(Op.logSignCheckpoint, [seeds, utf8(origin), number(size), root, randomness]);
    return {note: fromUtf8(at(parts, 0)), vkey: fromUtf8(at(parts, 1)), publicKey: at(parts, 2)};
  }

  /**
   * Takes what a witness answered to `add-checkpoint`. Returns the lines to
   * append to the note, with the type of each, and how many lines were left
   * out because they are not cosignatures of the listed keys: log that
   * number, a witness may be sending a kind that is not configured. Rejects
   * if a line of a listed key does not verify.
   */
  async witnessAnswer(checkpoint: {origin: string; size: number; root: Bytes}, witness: string, keys: readonly WitnessKey[], answer: string): Promise<{lines: {type: number; line: string}[]; ignored: number}> {
    const parts = await this.run(Op.logWitnessAnswer, [
      utf8(checkpoint.origin), number(checkpoint.size), checkpoint.root, utf8(witness),
      frame(keys.map(key => frame([number(key.type), key.key]))), utf8(answer),
    ]);
    const lines = unframe(at(parts, 0)).map(item => {
      const fields = unframe(item);
      return {type: toNumber(at(fields, 0)), line: fromUtf8(at(fields, 1))};
    });
    return {lines, ignored: toNumber(at(parts, 1))};
  }

  /** Checks a proof the way a client does. */
  async verifyAccountProof(size: number, root: Bytes, entry: AccountEntry, proof: AccountProof): Promise<void> {
    const ancestors = frame(proof.ancestors.map(ancestor => frame([ancestor.key, ancestor.value, ancestor.sibling, Uint8Array.of(ancestor.right ? 1 : 0)])));
    const encoded = frame([proof.lastEvent, proof.mapRoot, concat(proof.inclusion), proof.value, proof.left, proof.right, ancestors]);
    await this.run(Op.accountProofVerify, [number(size), root, entry.accountId, number(entry.era), number(entry.seq), entry.entryHash, entry.firstEntryHash, encoded]);
  }
}

/**
 * Root keys and policies. A root key is 160 secret bytes kept offline; each
 * holder signs the same policy bytes, and three signatures of the five make it valid.
 */
export class PolicyAuthority {
  constructor(private readonly bridge: Bridge) {}

  private async run(operation: number, fields: readonly Bytes[]): Promise<Bytes[]> {
    return unframe(await this.bridge.call(operation, frame(fields)));
  }

  /** The public key that is compiled into clients. */
  async rootPublicKey(seeds: Bytes): Promise<Bytes> {
    return at(await this.run(Op.rootPublicKey, [seeds]), 0);
  }

  async encode(policy: PolicyFields): Promise<Bytes> {
    const suites = (values: readonly number[]) => frame(values.map(value => number(value)));
    const parts = await this.run(Op.policyEncode, [
      number(policy.serial), number(policy.issued), number(policy.expires), suites(policy.writeSuites), suites(policy.readSuites),
      number(policy.minProtocolVersion), number(policy.deepStepDays),
      frame(policy.logKeys.map(key => frame([utf8(key.origin), key.key, number(key.notBefore), number(key.notAfter)]))),
      frame(policy.witnesses.map(witness => frame([utf8(witness.name), number(witness.operator), number(witness.type), witness.key]))),
      number(policy.quorum), number(policy.quorumPostQuantum), number(policy.quorumBoth),
    ]);
    return at(parts, 0);
  }

  /** One holder's signature over the policy. `randomness` is 32 fresh bytes. */
  async sign(seeds: Bytes, policy: Bytes, randomness: Bytes): Promise<Bytes> {
    return at(await this.run(Op.rootSignPolicy, [seeds, policy, randomness]), 0);
  }

  /** The policy with its signatures, as clients receive it. `root` is the position of the key among the five. */
  async assemble(policy: Bytes, signatures: readonly {root: number; signature: Bytes}[]): Promise<Bytes> {
    return at(await this.run(Op.policyAssemble, [policy, frame(signatures.map(item => frame([number(item.root), item.signature])))]), 0);
  }
}
