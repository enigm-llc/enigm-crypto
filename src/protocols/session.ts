import { hmac, sha256, sha512 } from '../core/primitives.js';
import { assertLength, clone, equal, frame, u32, utf8, wipe } from '../core/bytes.js';
import {
  advanceChain,
  initializeChain,
  ratchetDecrypt,
  ratchetDecryptWithMessageKey,
  ratchetEncrypt,
  type RatchetCiphertext,
} from './ratchet.js';
import {
  PROTOCOL_VERSION,
  type ChainState,
  type RandomSource,
  type SessionRole,
  type SessionState,
  type SkippedMessageKey,
} from '../core/types.js';

export const MAX_SKIP_DISTANCE = 2_000;
export const MAX_STORED_SKIPPED_KEYS = 1_000;

const sessionContext = (context: Uint8Array, epoch: number): Uint8Array =>
  frame(utf8('enigm-pq-v2-session'), context, u32(epoch));

const directionalContext = (context: Uint8Array, direction: 'initiator' | 'responder'): Uint8Array =>
  frame(context, utf8(direction));

const cloneChainState = (state: ChainState): ChainState => ({
  ...state,
  chainId: clone(state.chainId),
  chainKey: clone(state.chainKey),
});

const cloneSkippedMessageKey = (skipped: SkippedMessageKey): SkippedMessageKey => ({
  ...skipped,
  chainId: clone(skipped.chainId),
  messageKey: clone(skipped.messageKey),
});

const deriveEpochSecrets = (
  masterSecret: Uint8Array,
  context: Uint8Array,
): { chainRoot: Uint8Array; rekeyRoot: Uint8Array } => ({
  // Preserve the epoch's directional-chain KDF while retaining only a
  // distinct one-way secret for future rekeys.
  chainRoot: clone(masterSecret),
  rekeyRoot: hmac(
    sha512,
    masterSecret,
    frame(utf8('enigm-pq-v2-future-rekey-root'), context),
  ).slice(0, 32),
});

export const validateSessionState = (state: SessionState): void => {
  if (
    state.version !== PROTOCOL_VERSION ||
    !Number.isSafeInteger(state.epoch) ||
    state.epoch < 0 ||
    state.skipped.length > MAX_STORED_SKIPPED_KEYS
  ) {
    throw new Error('Invalid session state.');
  }
  assertLength(state.sessionId, 32, 'Session identifier');
  assertLength(state.rootKey, 32, 'Session root key');
  assertLength(state.send.chainId, 16, 'Send chain identifier');
  assertLength(state.send.chainKey, 32, 'Send chain key');
  assertLength(state.receive.chainId, 16, 'Receive chain identifier');
  assertLength(state.receive.chainKey, 32, 'Receive chain key');
  if (
    !Number.isSafeInteger(state.send.counter) ||
    state.send.counter < 0 ||
    !Number.isSafeInteger(state.receive.counter) ||
    state.receive.counter < 0
  ) {
    throw new Error('Invalid session chain counter.');
  }
  for (const skipped of state.skipped) {
    assertLength(skipped.chainId, 16, 'Skipped chain identifier');
    assertLength(skipped.messageKey, 32, 'Skipped message key');
    if (!Number.isSafeInteger(skipped.counter) || skipped.counter < 0) {
      throw new Error('Invalid skipped message counter.');
    }
  }
};

export const initializeSession = (
  rootKey: Uint8Array,
  context: Uint8Array,
  role: SessionRole,
): SessionState => {
  assertLength(rootKey, 32, 'Session root key');
  const master = hmac(sha512, rootKey, frame(utf8('enigm-pq-v2-session-root'), context)).slice(0, 32);
  const scoped = sessionContext(context, 0);
  const { chainRoot, rekeyRoot } = deriveEpochSecrets(master, scoped);
  try {
    const id = sha256(frame(utf8('enigm-pq-v2-session-id'), master, context));
    const initiator = initializeChain(chainRoot, directionalContext(scoped, 'initiator'));
    const responder = initializeChain(chainRoot, directionalContext(scoped, 'responder'));
    return {
      version: PROTOCOL_VERSION,
      sessionId: id,
      epoch: 0,
      rootKey: rekeyRoot,
      send: role === 'initiator' ? initiator : responder,
      receive: role === 'initiator' ? responder : initiator,
      skipped: [],
    };
  } finally {
    wipe(master, chainRoot);
  }
};

export const sessionEncrypt = (
  state: SessionState,
  plaintext: Uint8Array,
  context: Uint8Array,
  randomSource?: RandomSource,
): { message: RatchetCiphertext; next: SessionState } => {
  validateSessionState(state);
  const encrypted = ratchetEncrypt(
    state.send,
    plaintext,
    sessionContext(context, state.epoch),
    randomSource,
  );
  return {
    message: encrypted.message,
    next: {
      ...state,
      sessionId: clone(state.sessionId),
      rootKey: clone(state.rootKey),
      send: encrypted.next,
      receive: cloneChainState(state.receive),
      skipped: state.skipped.map(cloneSkippedMessageKey),
    },
  };
};

const skippedIndex = (skipped: readonly SkippedMessageKey[], message: RatchetCiphertext): number =>
  skipped.findIndex((item) => item.counter === message.counter && equal(item.chainId, message.chainId));

export const sessionDecrypt = (
  state: SessionState,
  message: RatchetCiphertext,
  context: Uint8Array,
): { plaintext: Uint8Array; next: SessionState } => {
  validateSessionState(state);
  const existingIndex = skippedIndex(state.skipped, message);
  if (existingIndex >= 0) {
    const existing = state.skipped[existingIndex];
    if (!existing) throw new Error('Skipped session key is unavailable.');
    const plaintext = ratchetDecryptWithMessageKey(
      existing.messageKey,
      message,
      sessionContext(context, state.epoch),
    );
    const next: SessionState = {
      ...state,
      sessionId: clone(state.sessionId),
      rootKey: clone(state.rootKey),
      send: cloneChainState(state.send),
      receive: cloneChainState(state.receive),
      skipped: state.skipped
        .filter((_, index) => index !== existingIndex)
        .map(cloneSkippedMessageKey),
    };
    wipe(existing.messageKey);
    return { plaintext, next };
  }
  if (!equal(message.chainId, state.receive.chainId) || message.counter < state.receive.counter) {
    throw new Error('Replayed or unknown session message.');
  }
  const distance = message.counter - state.receive.counter;
  const advanced = advanceChain(state.receive, distance, MAX_SKIP_DISTANCE);
  if (state.skipped.length + advanced.skipped.length > MAX_STORED_SKIPPED_KEYS) {
    advanced.skipped.forEach((item) => wipe(item.messageKey));
    wipe(advanced.next.chainKey);
    throw new Error('Skipped message key capacity exceeded.');
  }
  try {
    const decrypted = ratchetDecrypt(
      advanced.next,
      message,
      sessionContext(context, state.epoch),
    );
    return {
      plaintext: decrypted.plaintext,
      next: {
        ...state,
        sessionId: clone(state.sessionId),
        rootKey: clone(state.rootKey),
        send: cloneChainState(state.send),
        receive: decrypted.next,
        skipped: [...state.skipped.map(cloneSkippedMessageKey), ...advanced.skipped],
      },
    };
  } catch (error) {
    advanced.skipped.forEach((item) => wipe(item.messageKey));
    wipe(advanced.next.chainKey);
    throw error;
  }
};

export const rekeySession = (
  state: SessionState,
  freshHybridSecret: Uint8Array,
  context: Uint8Array,
  role: SessionRole,
): SessionState => {
  validateSessionState(state);
  if (freshHybridSecret.length < 32) throw new Error('A fresh hybrid secret is required for rekeying.');
  const epoch = state.epoch + 1;
  const epochMaster = hmac(
    sha512,
    state.rootKey,
    frame(utf8('enigm-pq-v2-session-rekey'), freshHybridSecret, context, u32(epoch)),
  ).slice(0, 32);
  const scoped = sessionContext(context, epoch);
  const { chainRoot, rekeyRoot } = deriveEpochSecrets(epochMaster, scoped);
  try {
    const initiator = initializeChain(chainRoot, directionalContext(scoped, 'initiator'));
    const responder = initializeChain(chainRoot, directionalContext(scoped, 'responder'));
    state.skipped.forEach((item) => wipe(item.messageKey));
    wipe(state.rootKey, state.send.chainKey, state.receive.chainKey);
    return {
      version: PROTOCOL_VERSION,
      sessionId: clone(state.sessionId),
      epoch,
      rootKey: rekeyRoot,
      send: role === 'initiator' ? initiator : responder,
      receive: role === 'initiator' ? responder : initiator,
      skipped: [],
    };
  } finally {
    wipe(epochMaster, chainRoot);
  }
};

export const wipeSession = (state: SessionState): void => {
  state.skipped.forEach((item) => wipe(item.messageKey));
  wipe(state.rootKey, state.send.chainKey, state.receive.chainKey);
};
