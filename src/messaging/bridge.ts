import type {Bytes} from './wire.js';

/** Why a call into the core did not return a result. */
export type Status = 'input' | 'rejected' | 'key-mismatch' | 'waiting' | 'state' | 'storage' | 'failed';

const STATUS: Readonly<Record<number, Status>> = {
  1: 'input',
  2: 'rejected',
  3: 'key-mismatch',
  4: 'waiting',
  5: 'state',
  6: 'storage',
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
 * The way into the core. On a phone this is the native module; the core runs
 * in native code and keys never enter the JavaScript heap.
 *
 * `call` resolves with the framed result or rejects with an `EcPqaiError`.
 */
export interface Bridge {
  call(operation: number, input: Bytes): Promise<Bytes>;
}
