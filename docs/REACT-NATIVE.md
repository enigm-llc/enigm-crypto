# React Native and Hermes

Install the reviewed npm release or release tarball, then import public entry points:

```ts
import { utf8 } from '@enigm/crypto/core';
import { createEnigmMessageClient } from '@enigm/crypto/sdk';
```

The `react-native` export condition resolves to bundled CommonJS. ESM and CommonJS are built
from the same source. Metro versions without export-condition support can process the root
compiled entry; verify the resolver behavior for your supported React Native versions.

## Native engine (automatic)

The package ships a native primitive engine for React Native iOS in Rust (`native/`): ML-DSA-65
keygen/sign/verify, ML-KEM-768 keygen/encapsulate/decapsulate, Ed25519 keygen/sign/strict
verify, X25519, SHA-256/512, HMAC/HKDF-SHA512 and AES-256-GCM, exposed as a synchronous JSI binding by the autolinked `EnigmCrypto` pod
(`ios/EnigmCryptoNative.xcframework`, a dynamic framework). Installing the package and running
`pod install` is all an app does; the API, inputs and outputs are unchanged.

- Selection happens once per runtime, on the first cryptographic operation. Node.js, browsers and
  any runtime without the binding use the JavaScript engine (@noble).
- Before a native binding is used it must pass a known-answer self-test against values produced
  by the JavaScript engine, including rejection of modified signatures. A missing, stale
  (different ABI version) or failing binding is never used.
- Fallback is silent in production: results are byte-identical, only slower. When `__DEV__` is
  true a single `console.warn` explains why the native engine is unavailable and how to relink it.
- `cryptoBackend()` returns `'native'` or `'js'` for diagnostics and QA; apps never need it.
- Protocol logic, transcripts, validation and errors stay in TypeScript. Only primitives run
  natively, so every protocol (envelopes, sealed sender, sessions, transparency) benefits.
- Inputs are read in place from `Uint8Array` views and outputs are fresh `ArrayBuffer`s zeroed
  when collected; private keys never become JavaScript strings.
- Shared vectors (`npm run test:native`, CI job `native`) require the Rust engine to reproduce the
  JavaScript engine, including Ed25519 edge cases (torsion, small-order R and A, non-canonical
  encodings, S ≥ ℓ), X25519 low-order and non-canonical u, AES-GCM tag rejection and ML-KEM
  implicit rejection.
- The JSI binding validates every view against its real `ArrayBuffer` before taking a pointer:
  offsets and lengths must be finite, integral, non-negative and in range, and all arguments are
  read before any pointer is resolved. `npm run test:jsi-bridge` (macOS; CI job `jsi-bridge` and the
  release gate) runs the shipped binding inside a real Hermes runtime with the native engine under
  AddressSanitizer and UndefinedBehaviorSanitizer, including forged NaN/infinite/fractional views,
  proxies and getters; `npm run test:bridge` unit-tests the bounds check on any platform.

Measured on a physical iPhone (Hermes, debug build, 25 envelopes of 64 bytes): `open` 23 ms
versus 5.5 s with the JavaScript engine, `seal` 36 ms versus 8.7 s, identity plus KEM bundle
generation 3 ms versus 0.5 s. With fixed entropy both engines produced identical identity, bundle
and envelope bytes and opened each other's envelopes. Android is not yet shipped and uses the
JavaScript engine; see the Android plan in the repository (`docs/ANDROID-NATIVE-PLAN.md`).

Maintainers rebuild the framework with `npm run build:ios-native` (macOS, Xcode, Rust 1.99.0).
The framework is a build output: it is produced for the release tarball and is not committed.

## Private key format

`PrivateIdentity.mlDsaSeed` (32 bytes) and `PrivateKemBundle.mlKemSeed` (64 bytes) replace the
expanded ML-DSA/ML-KEM private keys. Keys stored by an earlier candidate are rejected with
`EnigmKeyError` code `KEY_FORMAT_CHANGED` and must be regenerated and republished; a seed that
does not derive its stored public key raises `KEY_MISMATCH`. Call `clearVerificationCache()` on
lock, logout or account switch to drop cached bundle-signature results (hashes of public data).

## Runtime requirements

The package does not require or install global `TextEncoder`, `TextDecoder` or `Buffer`.
Its internal UTF-8 decoder rejects invalid input. Compiled dependency tree shaking removes
unused eager initialization; direct imports of `src` or individual Noble modules do not have
this compiled-entry guarantee.

Provide an OS-backed `RandomSource` and install an OS-backed `crypto.getRandomValues` provider
before invoking key generation/signing. Supplying only `RandomSource` does not satisfy curve
scalar blinding. React Native does not supply that CSPRNG in every runtime. Choose and validate
a native provider in the host application; do not use deterministic entropy or `Math.random`.
The SDK intentionally leaves native provider selection and storage policy to the host.

```ts
// nativeRandomBytes is your reviewed native OS CSPRNG adapter.
const randomSource = (length: number): Uint8Array => nativeRandomBytes(length);
// Separately initialize the host's native crypto.getRandomValues provider.
```

Use [secure adapter contracts](ADAPTERS.md) for Keychain/Keystore-backed encrypted records,
fresh private-key buffer ownership and complete receive-operation locks. Preserve existing
state/labels through explicit migrations; never reset sessions to make an upgrade succeed.

## Platform verification

The repository's runtime checks test compiled ESM/CJS/RN imports and strict decoding. The
additional Hermes harness was exercised with React Native 0.77's macOS Hermes VM:

```sh
# Contributor commands from a source checkout, not an installed npm package:
npm run test:runtime
npm run test:package
node scripts/verify-hermes-runtime.mjs /absolute/path/to/rn-app/node_modules
```

This evidence does not cover every Hermes/Metro version or constitute physical iOS/Android
acceptance. Verify cold startup, native entropy, secure persistence, delayed messages,
history/recovery, account isolation, and image/audio/video/document behavior on each supported
platform. Remove application compatibility shims only after all dependencies and device paths
are verified. The iOS native engine is optional for correctness; Android ships no native module yet.

## Messaging core

Messaging (`@enigm/crypto/messaging`) runs in a second native library, built
from `core/`. Its binding is `cpp/EcpqaiJsi.cpp`, shared by both platforms,
and installs `globalThis.__ecpqai`; `nativeBridge()` in the library requests
the `Ecpqai` module and wraps it. Unlike the primitive engine there is no
JavaScript fallback: without the native core, messaging is refused.

On Android it runs where section 14.5 of the specification says: Android 10
or later, in a 64-bit process. An application may support older versions, or
build for 32-bit processors as well: there `nativeBridge()` throws `failed`,
and the rest of the package works as usual.

The module needs the New Architecture. Bundlers that do not read the exports
map of the package (Metro before 0.79 by default) resolve
`@enigm/crypto/messaging` through `messaging/package.json`. The messaging
layer uses no `TextDecoder`, `Buffer` or Node module, none of which Hermes
has.

Calls copy their input, run on a worker thread of the binding in the order
they were made, and answer on the JavaScript thread.

| Platform | State |
| --- | --- |
| iOS | Built and checked on macOS with Xcode 26 and React Native 0.77: `scripts/build-ios-core.sh` produces `EcpqaiCore.xcframework` for device and simulator; `cpp/EcpqaiJsi.cpp` and `ios/Ecpqai.mm` compile without warnings; `scripts/test-jsi-binding.sh` runs the binding in Hermes with the address and undefined-behaviour sanitizers, in CI and before every release, including tearing the runtime down with calls in flight and refusing non-finite or fractional bounds; the tests of the core pass on macOS and inside the iOS simulator. A release build of a bare React Native 0.77 app with the pod linked ran `examples/react-native-check` in the iOS 18.6 simulator: session setup 5 ms, send 2 ms. A release build of the same app, React Native 0.77.3 with the pod linked through CocoaPods, ran `examples/react-native-check` (`check.js` and `state-check.js`) on an iPhone 17 Pro Max with iOS 27.2.1: session setup 2 ms, send under 1 ms; the device state checks (checkpoint anchored by the driver, a newer list reported by a deleted message and kept across a reopened store, remaining packets only to verified devices, a repeated removal) passed. |
| Android | Built and run with React Native 0.77 (New Architecture, Hermes, NDK 27.1): `scripts/build-android-core.sh` builds `libecpqai_core.so` for arm64-v8a, and for x86_64 emulators, into `android/src/main/jniLibs` (the release workflow builds them; packages carry them prebuilt), about 3 MB each, with segments aligned to 16 KB and only the C interface exported; the module in `android/` is autolinked and its `libecpqai.so` exports `JNI_OnLoad` alone. A release build of a bare app with the module ran `examples/react-native-check` on x86_64 emulators with Android 10, with Android 15 and with Android 16 and 16 KB pages: a service made of library calls, two accounts in two stores, a message from one to the other, a store reopened and a wrong storage key refused. The same app, built for four architectures, starts on Android 9 and in a 32-bit process, where the core is refused and the other protocols work, and gets `unsupported` on an emulated processor without AES instructions. Not done yet: a run on a physical arm64 phone. |

Both platforms were also run against a service: `examples/react-native-check/service-check.js`
on an Android 15 emulator and in an iOS 18.6 simulator at the same time, each with its own
account, through the HTTP API of the service with a PostgreSQL store. Each learnt the other
from the transparency log, and a message went in each direction (`ServiceClient` carries the
bytes; the application supplies the request and its authentication).

Before either ships: build with the release toolchain, run the tests of
`core/tests` on a device, and repeat the constant-time checks of the
specification on the binary that ships. `scripts/check-constant-time.sh`
checks the selection at the end of FrodoKEM decapsulation; with Apple's
compiler for iOS it finds no conditional select in the vendored code at any
optimisation level, and finds them when the barrier is taken out. A
statistical timing test on an Apple M2 shows no difference between valid
and invalid ciphertexts.
