import {EcPqaiError, type Bridge} from './bridge.js';
import type {Bytes} from './wire.js';

interface Exports {
  readonly memory: WebAssembly.Memory;
  ecpqai_alloc(length: number): number;
  ecpqai_free(pointer: number, length: number): void;
  ecpqai_verify(operation: number, input: number, length: number): number;
}

/**
 * The verifying part of the core as WebAssembly, for browsers and Node. It
 * checks signatures, device lists, policies, checkpoints and proofs; it has
 * no store and no sessions, and every other operation is refused.
 *
 * `source` is the content of `ecpqai-verify.wasm`, or a compiled module.
 */
export async function wasmBridge(source: BufferSource | WebAssembly.Module): Promise<Bridge> {
  const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source);
  const instance = await WebAssembly.instantiate(module, {});
  const core = instance.exports as unknown as Exports;
  return {
    call(operation: number, input: Bytes): Promise<Bytes> {
      const pointer = core.ecpqai_alloc(input.length);
      new Uint8Array(core.memory.buffer, pointer, input.length).set(input);
      const answer = core.ecpqai_verify(operation, pointer, input.length);
      core.ecpqai_free(pointer, input.length);
      // The memory may have grown during the call: look at it again.
      const head = new DataView(core.memory.buffer, answer, 5);
      const status = head.getUint8(0);
      const length = head.getUint32(1, true);
      const result = new Uint8Array(core.memory.buffer, answer + 5, length).slice();
      core.ecpqai_free(answer, 5 + length);
      return status === 0 ? Promise.resolve(result) : Promise.reject(EcPqaiError.fromCode(status));
    },
  };
}
