import {frame, unframe, type Bytes} from './wire.js';

/** Why a call into the core did not return a result. */
export type Status = 'input' | 'rejected' | 'key-mismatch' | 'waiting' | 'state' | 'storage' | 'unsupported' | 'failed';

const STATUS: Readonly<Record<number, Status>> = {
  1: 'input',
  2: 'rejected',
  3: 'key-mismatch',
  4: 'waiting',
  5: 'state',
  6: 'storage',
  7: 'unsupported',
};

export class EcPqaiError extends Error {
  readonly status: Status;

  constructor(status: Status) {
    super(`EC-PQAI: ${status}`);
    this.name = 'EcPqaiError';
    this.status = status;
  }

  static fromCode(code: number): EcPqaiError {
    return new EcPqaiError(STATUS[code] ?? 'failed');
  }
}

/**
 * The way into the core. On a phone this is the native module, and the core runs
 * in native code. Secrets that the caller passes in `input` are in JavaScript.
 *
 * `call` resolves with the framed result or rejects with an `EcPqaiError`.
 * `input` is cleared after that: a bridge that needs it for longer copies it.
 */
export interface Bridge {
  call(operation: number, input: Bytes): Promise<Bytes>;
}

/**
 * Runs an operation. The request is a copy of every field, and some of them are
 * secret, so this buffer is cleared when the core has answered. The fields are not.
 */
export async function run(bridge: Bridge, operation: number, fields: readonly Bytes[]): Promise<Bytes[]> {
  const input = frame(fields);
  try {
    return unframe(await bridge.call(operation, input));
  } finally {
    // Empty if the bridge handed the buffer over to a worker: then it cannot be cleared here.
    if (input.length > 0) input.fill(0);
  }
}
