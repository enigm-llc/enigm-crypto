# Enigm Crypto

`@enigm/crypto` is an Apache-2.0 TypeScript library for hybrid classical and post-quantum
cryptography, with a portable messaging SDK. It runs through public ESM, CommonJS and
React Native entry points. It provides no built-in network transport, platform storage,
UI, analytics or telemetry. Host-supplied adapters control persistence and network requests.

**Status:** `1.2.0` is the release candidate and is not yet published to npm or approved for
production. `1.1.0` and `1.0.1` were released on GitHub. `1.0.0` exists only as a GitHub release, was never published to npm and is unsupported
(see the [changelog](CHANGELOG.md)). The library has not completed an independent
cryptographic audit and is not a FIPS 140-3 validated module. The message SDK encrypts content
but exposes participant/routing metadata; it is **not a server-blind anonymous messaging
protocol**. Read [Security](SECURITY.md), [Privacy](docs/PRIVACY.md) and the
[security assessment](docs/SECURITY-ASSESSMENT.md) before integration.

## EC-PQAI

The next protocol of the library is being built in this repository next to
the current one. It is specified in [EC-PQAI](docs/EC-PQAI.md): sessions set
up with X25519, ML-KEM-1024 and FrodoKEM-1344, identities that sign with
Ed25519 and ML-DSA-87, device lists signed by devices, history under a key
that only devices hold, and key transparency with witnesses.

| Part | Where | State |
| --- | --- | --- |
| Core: sessions, messages, history, device lists, policy, transparency, encrypted store | `core/` (Rust) | Implemented and tested on Linux |
| Reference for test vectors | `reference/` (Python) | Agrees with the core byte for byte |
| TypeScript layer | `src/messaging` | Tested against the core |
| What needs no device, for browsers and Node | WebAssembly build of `core/` | Tested in Node |
| iOS module | `ios/Ecpqai.mm`, `cpp/` | Built with Xcode 26; run in an app in the iOS simulator |
| Android module | `android/`, `cpp/` | Built for 64-bit ARM and for x86-64 emulators, from Android 10; run in an app on emulators |
| Service side: log, checkpoints, witness answers, policy | `core/src/log.rs`, `LogOperator`, `PolicyAuthority` | Tested in Node through WebAssembly |
| Client of a service, and the driver that runs the protocol for a device | `ServiceClient`, `MessagingDriver` | Tested against a service |
| Root keys and policy from the command line | `tools/ceremony.mjs` | Tested |

It has not been audited, nor run on a physical Android phone, and nothing in
the released package uses it yet. See [Messaging API](docs/MESSAGING-API.md).

## Installation

After the first approved npm release is available:

```sh
npm install @enigm/crypto
```

For GitHub releases, install the corresponding reviewed tarball after verifying its checksum and
GitHub provenance against the intended repository and commit:

```sh
npm install ./enigm-crypto-1.2.0.tgz
```

When upgrading from 1.0.1, keep a durable device-scoped driver store and
schedule another pump on `ReceiveDeferred`. See [receive limits](docs/MESSAGING-API.md)
and [attachment compatibility](docs/ADAPTERS.md) before opting into new features.

Node.js 22.12 or newer is supported. Browser and React Native runtimes must provide OS-backed
entropy, including `crypto.getRandomValues` for curve scalar blinding even when an explicit
`RandomSource` is supplied. See [React Native](docs/REACT-NATIVE.md). The compiled imports
need no `TextEncoder`, `TextDecoder` or `Buffer` and install no global text polyfills.
Noble dependencies are pinned and bundled in each compiled entry point; npm also installs
the declared dependencies. TypeScript source is included for review, not as a supported deep import.

## Quick start

This local example creates both endpoints. In an application, each endpoint keeps its own
private keys, and recipient keys must be verified before encryption.

```ts
import {
  equal, generateIdentity, generateKemBundle, open, publicIdentity,
  publicKemBundle, seal, utf8, wipe,
} from '@enigm/crypto';

const sender = generateIdentity();
const recipient = generateIdentity();
const bundle = generateKemBundle(recipient, Date.now() + 60_000);
const context = utf8('example|conversation:42|sender:a|recipient:b|message:1');
const original = utf8('hello');
let plaintext: Uint8Array | undefined;
try {
  const envelope = seal({
    sender, recipientIdentity: publicIdentity(recipient),
    recipient: publicKemBundle(bundle), plaintext: original, context,
  });
  plaintext = open({
    sender: publicIdentity(sender), recipientIdentity: publicIdentity(recipient),
    recipient: bundle, envelope, context,
  });
  if (!equal(original, plaintext)) throw new Error('Round trip failed');
} finally {
  wipe(original, sender.mlDsaSeed, sender.ed25519SecretKey,
    recipient.mlDsaSeed, recipient.ed25519SecretKey,
    bundle.mlKemSeed, bundle.x25519SecretKey);
  if (plaintext) wipe(plaintext);
}
```

`wipe` overwrites caller-owned byte arrays on a best-effort basis; JavaScript strings,
engine copies and garbage collection prevent a guaranteed memory-erasure claim.

## Public modules

| Import | Responsibility |
| --- | --- |
| `@enigm/crypto` | Complete API, including existing low-level exports |
| `@enigm/crypto/core` | Bytes, strict UTF-8, canonical base64 and shared types |
| `@enigm/crypto/primitives` | Hybrid identities, signatures and KEM bundles |
| `@enigm/crypto/protocols` | Envelopes, sessions, ratchets, group epochs, content and transparency |
| `@enigm/crypto/codecs` | Canonical binary wire encodings |
| `@enigm/crypto/sdk` | Message, device, session, attachment and transparency clients; adapter types |

The suite is `ENIGM-PQ-V2-MLKEM768-X25519-MLDSA65-ED25519-AES256GCM-HKDFSHA512`:
ML-KEM-768 and X25519 contribute to key establishment, both ML-DSA-65 and Ed25519 signatures
are required, and HKDF-SHA-512 separates keys for AES-256-GCM. An optional supplemental
secret never substitutes for either baseline key-establishment contribution or signature.

## Messaging SDK

The SDK constructs per-device message key packets, verifies authenticated sender attribution,
persists session state, and handles binary attachments. It preserves existing Enigm V2 wire
formats. The host supplies secure storage, device-key lifecycle, native entropy, authenticated
transport and trusted transparency configuration through [explicit adapters](docs/ADAPTERS.md).

See [SDK integration](docs/SDK.md) for factory inputs, message flow, limits, recovery and
migration. The message client requires a key-transparency verifier and refuses to start a session
with a recipient whose identity proof does not verify with fresh witness quorum. The executable
[message example](examples/messages.ts) demonstrates a new and an established session against a
simulated in-process log and witness; production proofs come from an authenticated transparency service.

For files, send the returned file key inside an authenticated encrypted message:

```ts
import { encryptEnigmAttachment, decryptEnigmAttachment } from '@enigm/crypto/sdk';
// binaryFile and randomSource are supplied by the host.
const { encrypted, fileKey } = encryptEnigmAttachment(binaryFile, randomSource);
const recovered = decryptEnigmAttachment(encrypted, fileKey);
```

Images, audio, video and documents share this API. Attachments are buffered in memory and
preserve UTF-8 base64 inside the encrypted payload; this is not a streaming file codec.

## Security and integration boundaries

- Supply each new recipient's complete witnessed transparency proof; the message SDK verifies it before
  sealing and rejects missing, stale or mismatched proofs.
- Run the shipped [adapter conformance checks](docs/ADAPTERS.md#adapter-conformance) on device and keep
  backup-restore, crash and cross-process evidence before enabling messaging.
- Keep private identities, prekeys, session and recovery state in account/device-scoped secure storage.
- Implement idempotent per-session one-time-key claims and retain their tombstones for delayed retries.
- Serialize complete receive operations in addition to the SDK's durable pending-consumption journal.
- Preserve private prekeys needed for delayed delivery and historical migration.
- Bind associated data to unambiguous protocol, conversation, device, message and content identifiers.
- Persist ratchet advancement before acknowledging delivery; deduplicate transport deliveries separately.
- Rotate group epochs on membership changes; do not share prior secrets with new members.
- SDK history recovery deliberately permits repeated history reads and weakens historical forward secrecy
  to the security of retained recovery/session state.
- Set response/file limits before parsing or allocating. Witness continuity is not proof of current revocation status.
- Sender-sealed envelopes hide identity inside ciphertext; they do not hide network source, routing, timing or size.

The [protocol specification](docs/PROTOCOL.md), [key transparency contract](docs/KEY-TRANSPARENCY.md)
and [threat model](docs/THREAT-MODEL.md) explain these boundaries.

## Examples and development

From a source checkout:

```sh
npm ci --ignore-scripts
npm run check
npm test
npm run examples
npm run test:runtime
npm run test:package
npm run pack:verify
npm run release:check
```

To run a shipped TypeScript example in a separate Node.js project, install the reviewed
package/tarball and a TypeScript runner:

```sh
npm install --save-dev tsx
npx tsx node_modules/@enigm/crypto/examples/envelope.ts
npx tsx node_modules/@enigm/crypto/examples/messages.ts
```

Examples use generated demonstration data; the volatile adapter is unsuitable for production.
[Contributing](CONTRIBUTING.md), [release preparation](docs/RELEASE.md) and the
[changelog](CHANGELOG.md) describe maintenance. Report suspected vulnerabilities privately
through [SECURITY.md](SECURITY.md).
