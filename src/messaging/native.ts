import {EcPqaiError, type Bridge} from './bridge.js';
import type {Bytes} from './wire.js';

const NATIVE_GLOBAL = '__ecpqai';
const NATIVE_MODULE = 'Ecpqai';
const ABI_VERSION = 1;

interface NativeBinding {
  readonly abiVersion: number;
  open(): number;
  close(session: number): void;
  call(session: number, operation: number, input: Bytes, resolve: (result: ArrayBuffer) => void, reject: (status: number) => void): void;
}

type Host = typeof globalThis & {
  __turboModuleProxy?: (name: string) => unknown;
  nativeModuleProxy?: object;
  [NATIVE_GLOBAL]?: unknown;
};

function isBinding(value: unknown): value is NativeBinding {
  if (typeof value !== 'object' || value === null) return false;
  const binding = value as Record<string, unknown>;
  return binding.abiVersion === ABI_VERSION &&
    typeof binding.open === 'function' && typeof binding.close === 'function' && typeof binding.call === 'function';
}

/** Requesting the TurboModule makes React Native install the binding on this runtime. */
function requestBinding(host: Host): unknown {
  if (host[NATIVE_GLOBAL] !== undefined) return host[NATIVE_GLOBAL];
  try {
    if (typeof host.__turboModuleProxy === 'function') host.__turboModuleProxy(NATIVE_MODULE);
    else if (host.nativeModuleProxy) Reflect.get(host.nativeModuleProxy, NATIVE_MODULE);
  } catch {
    // Reported below.
  }
  return host[NATIVE_GLOBAL];
}

/**
 * The core linked into the application. There is no JavaScript fallback:
 * messaging without the native core is refused rather than run with keys in
 * the JavaScript heap.
 */
export interface NativeBridge extends Bridge {
  /** Releases the session and erases its keys from memory. */
  close(): void;
}

export function nativeBridge(): NativeBridge {
  const binding = requestBinding(globalThis as Host);
  if (!isBinding(binding)) throw new EcPqaiError('failed');
  const session = binding.open();
  let closed = false;
  return {
    call(operation: number, input: Bytes): Promise<Bytes> {
      if (closed) return Promise.reject(new EcPqaiError('state'));
      return new Promise((resolve, reject) => {
        binding.call(session, operation, input,
          result => resolve(new Uint8Array(result)),
          status => reject(EcPqaiError.fromCode(status)));
      });
    },
    close(): void {
      if (closed) return;
      closed = true;
      binding.close(session);
    },
  };
}
