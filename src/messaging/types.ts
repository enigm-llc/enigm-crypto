import type {Bytes} from './wire.js';

/** A device of an account. */
export interface Peer {
  readonly accountId: Bytes;
  readonly deviceId: Bytes;
}

/** Something this device signed, to hand to the service. */
export interface Published {
  readonly encoded: Bytes;
  readonly signature: Bytes;
}

/** An entry of a device list with its signature. */
export type SignedEntry = Published;

/** Where the store lives and what protects it. */
export interface StoreOptions {
  /** Absolute path of the store file, without `.` or `..` steps. */
  readonly path: string;
  /** 32 bytes, sealed by the platform's hardware key and opened once per unlock. */
  readonly storageKey: Bytes;
  /** The generation the application noted outside the store; 0 for a new device. */
  readonly knownGeneration: number;
  /** At least 32 random bytes created once for this device and kept with the storage key. */
  readonly deviceSecret: Bytes;
  readonly accountId: Bytes;
}

export interface Created {
  readonly deviceId: Bytes;
  /** The first entry of the account's device list. */
  readonly entry: SignedEntry;
  readonly setupKey: Published;
  readonly receiveKey: Published;
  readonly generation: number;
}

export interface Joined {
  readonly deviceId: Bytes;
  readonly identityPublicKey: Bytes;
  readonly setupKey: Published;
  readonly receiveKey: Published;
  readonly generation: number;
}

export interface Opened {
  /** The store is older than `knownGeneration`: call `recoverFromRestore` before sending. */
  readonly restored: boolean;
  readonly generation: number;
}

export interface State {
  readonly checkpointSize: number;
  readonly generation: number;
  readonly restored: boolean;
  readonly accountId: Bytes;
  readonly deviceId: Bytes;
  readonly identityPublicKey: Bytes;
}

export interface Maintenance {
  readonly receiveKey?: Published;
  readonly setupKey?: Published;
  readonly rotateHistory: boolean;
  readonly policyExpired: boolean;
  readonly generation: number;
}

export interface ListChange {
  /** The account started from zero: show it to the user as a change of keys. */
  readonly newEra: boolean;
  readonly added: Bytes[];
  readonly removed: Bytes[];
  readonly generation: number;
}

export interface Ancestor {
  readonly key: Bytes;
  readonly value: Bytes;
  readonly sibling: Bytes;
  readonly right: boolean;
}

/** The proof that the log records a state of an account's device list. */
export interface AccountProof {
  readonly lastEvent: Bytes;
  readonly mapRoot: Bytes;
  readonly inclusion: Bytes[];
  readonly value: Bytes;
  readonly left: Bytes;
  readonly right: Bytes;
  readonly ancestors: Ancestor[];
}

export interface Content {
  /** Defined by the application. */
  readonly contentType: number;
  readonly sentAt: number;
  readonly body: Bytes;
}

export interface Packet {
  readonly to: Peer;
  readonly packet: Bytes;
}

export interface Sent {
  /** The object to store once for all recipients. */
  readonly object: Bytes;
  readonly contentHash: Bytes;
  readonly messageId: Bytes;
  readonly packets: Packet[];
  /** Devices without a session yet: create sessions, then call `sendRemaining`. */
  readonly missing: Peer[];
  /** The capsule of this account, unless the message is not kept. */
  readonly capsule?: Bytes;
  /** Note this outside the store before anything leaves the device. */
  readonly generation: number;
}

export type Action =
  | {readonly kind: 'fetch-list'; readonly accountId: Bytes}
  | {readonly kind: 'fetch-keys'; readonly peer: Peer}
  | {readonly kind: 'alert'; readonly reason: Bytes};

export interface Delivery {
  readonly from: Peer;
  readonly conversationId: Bytes;
  readonly messageId: Bytes;
  readonly contentHash: Bytes;
  readonly packet: Bytes;
  /** Legacy wire hint. The core uses its local verification state for admission. */
  readonly knownAccount: boolean;
}

export interface Received {
  /** 0: kept in history. 1: not kept. */
  readonly retention: number;
  /** To acknowledge the packet with, unless the message is not kept. */
  readonly capsule?: Bytes;
  /** False if the message had been processed before. */
  readonly new: boolean;
  readonly generation: number;
  readonly actions: Action[];
}

export type Notice =
  | {readonly kind: 'nothing'}
  | {readonly kind: 'session-dropped'}
  | {readonly kind: 'link-offer'}
  | {readonly kind: 'link-accept'; readonly offerTranscript: Bytes}
  | {readonly kind: 'history-key'}
  | {readonly kind: 'verified'};

export interface Retried {
  readonly conversationId: Bytes;
  readonly messageId: Bytes;
  readonly contentHash: Bytes;
  readonly retention: number;
  readonly capsule?: Bytes;
}

export interface HistoryRotation {
  readonly packets: Packet[];
  readonly newEpoch: number;
  /** For the service, with `link`, to move the account to the new epoch. */
  readonly check: Bytes;
  readonly link: Bytes;
  readonly generation: number;
}

export interface EncryptedFile {
  readonly header: Bytes;
  readonly commitment: Bytes;
  readonly chunks: Bytes[];
  readonly chunkList: Bytes;
  readonly fileHash: Bytes;
}

export interface Policy {
  readonly encoded: Bytes;
  readonly serial: number;
  readonly expires: number;
}

export interface Checkpoint {
  readonly origin: string;
  readonly size: number;
  readonly root: Bytes;
}

export interface VerifiedDeviceList {
  readonly era: number;
  readonly seq: number;
  readonly head: Bytes;
  readonly genesis: Bytes;
  readonly devices: {readonly deviceId: Bytes; readonly identityPublicKey: Bytes}[];
  /** The account the entries name. */
  readonly accountId: Bytes;
  /** What the first entry says the era before it ended with; zeros for era 0. */
  readonly previousEraHead: Bytes;
}

/** Whom a published key names, read by a service before storing it. */
export interface PublishedKeyOwner {
  readonly accountId: Bytes;
  readonly deviceId: Bytes;
  readonly serial: number;
  readonly notBefore: number;
  readonly notAfter: number;
  readonly keyId: Bytes;
}

/** The role of an account in a conversation that has a membership chain (section 8.7). */
export type MembershipRole = 'member' | 'administrator';

/** One change of a membership entry. A removal carries no role. */
export type MembershipChange =
  | {readonly kind: 'add'; readonly accountId: Bytes; readonly role: MembershipRole}
  | {readonly kind: 'remove'; readonly accountId: Bytes}
  | {readonly kind: 'role'; readonly accountId: Bytes; readonly role: MembershipRole};

/** The chain of a conversation as this device holds it. */
export interface Membership {
  readonly seq: number;
  /** Entry hash of the last entry. Members show each other its first 16 bytes. */
  readonly head: Bytes;
  /** A different entry was shown for a position held: nothing is sent to the conversation. */
  readonly forked: boolean;
  readonly members: {readonly accountId: Bytes; readonly role: MembershipRole}[];
  /** Accounts that were members and are no longer. */
  readonly former: Bytes[];
}

/** The result of accepting membership entries. */
export interface MembershipAccepted {
  /** The position now held, or absent if nothing was applied because device lists must be fetched first. */
  readonly seq?: number;
  readonly actions: Action[];
  readonly generation: number;
}

/** How what a member says it holds compares with the chain held. */
export type MembershipObservation = 'same' | 'behind' | 'fork';

/** What a service reads from a membership entry before appending it. The signature is not checked. */
export interface MembershipEntryHeader {
  readonly conversationId: Bytes;
  readonly seq: number;
  readonly previous: Bytes;
  readonly signer: Peer;
  readonly time: number;
  readonly entryHash: Bytes;
  readonly changes: MembershipChange[];
}

/** The clear header of a message object and its content hash. */
export interface ObjectHeader {
  readonly conversationId: Bytes;
  readonly messageId: Bytes;
  readonly from: Peer;
  readonly retention: number;
  readonly contentHash: Bytes;
}
