# Changelog

## Unreleased

- Verify Ed25519 as section 3.1 of `docs/EC-PQAI.md` says: the cofactorless
  equation, and no R of small order, in the verifiers of hybrid signatures and
  of witness cosignatures. The verifier of the other protocols does not change.
  Sections 12.2 and 12.3 now name the rule for cosignatures.
- Section 17 of `docs/EC-PQAI.md` says which parts have a symbolic model:
  removal of a device and transparency have one.
- Erase the blocks released through the allocator of the EC-PQAI core and, after a
  call to an operation outside a closed list of public ones, a fixed region of the
  stack: 1280 KiB in native code and 896 KiB in WebAssembly, more than was measured
  in optimised builds. The SLH-DSA part of a root key and the state of SHA-512 and
  HMAC are erased when they are dropped. This reduces what stays in memory and is
  not a guarantee: registers, copies made by the system, what the caller holds and
  builds without optimisation are not covered. A thread that calls the C interface
  directly needs a stack of at least 2 MB.
- The WebAssembly module exports only the interface of the core. The
  documentation names the operations that take a private key.
- The TypeScript layer clears its own buffer of each request to the EC-PQAI core
  once it has been answered. The arguments and other copies belong to the caller.
  A custom `Bridge` that needs its `input` after that has to copy it.
- `create`, `join` and `open` refuse a processor without AES instructions with
  the new status `unsupported` (7), as section 14.4 of `docs/EC-PQAI.md` asks.
- On Android the EC-PQAI core runs where section 14.5 of `docs/EC-PQAI.md`
  says: Android 10 or later, in a 64-bit process. The package carries it for
  `arm64-v8a`, and for `x86_64` emulators, and no longer for `armeabi-v7a` and
  `x86`. An application may still support older versions or build for 32-bit
  processors: there `nativeBridge()` throws, and the rest of the package works
  as before.
- The C header names every operation of the core, with those of membership
  chains and of waiting packets.

## 1.2.0 — Release candidate

- Specify and implement membership chains of conversations (`docs/EC-PQAI.md`
  section 8.7): entries signed by device identity keys that say which accounts
  belong to a conversation and which of them administer it, as section 8.1
  requires. The client keeps one chain per conversation and refuses to send to
  an account outside it, or to a conversation whose chain has forked. An entry
  by a device that has left its account counts only when a later entry by an
  administrator's active device covers it. Operations 38 and 170 to 174;
  `MessagingClient.signMembership`, `acceptMembership`, `membership`,
  `observeMembership`, `forgetMembership`; `MessagingDriver.changeMembership`,
  `syncMembership`, `observeMembership` and the `onMembershipFork` callback;
  `ServiceClient.appendMembership` and `membershipEntries` for the service
  operations `membership/append` and `membership/get`, read in pages of
  `MEMBERSHIP_PAGE` (100) entries that the driver accepts together. Reference vectors cover
  the entry encoding. Open issue 11 is closed.
- `send` and `sendRemaining` now refuse accounts outside a membership chain the
  device holds for the conversation. Conversations without a chain behave as
  before.
- Entries of removed devices are covered only by an administrator of the last
  state reached through verified entries (or, for an unverifiable first entry,
  by an active device of the founding account), never by an administrator that
  those entries themselves added. Membership pages longer than requested are
  refused before they are kept, and a chain of exactly `MEMBERSHIP_ENTRIES_MAX`
  remaining entries is accepted.

## 1.1.0 — 2026-12-15 (GitHub release)

- Keep the 1.0.1 driver host contract. Without explicit configuration a durable
  rolling minute permits 12 receive work units per device and 8 per sending
  account. Handle `ReceiveDeferred` by scheduling a later pump at `retryAt`.
  The optional service policy can tighten local limits. The core decides
  admission from local verification even if the legacy host reports a known account.
- Persist the pending generation before acknowledgment and resume interrupted
  retry work. Reject duplicate roots and invalid supplemental secret inputs.
- Keep existing v2 attachment reads and writes with an 8 MiB default. Add
  independent send and receive limits, an optional native codec and opt-in
  authenticated binary attachment streams. Confirm reader support and review
  storage adapters before enabling the new format.
- Improve native session lifetime handling and Apple worker stack usage.
  Restrict the private package check to the protected release environment.

## 1.0.1 — 2026-12-11 (GitHub release)

Security release. `1.0.0` was tagged and attached to a GitHub release but never published to npm;
its iOS JSI bridge accepted non-finite view bounds and it is not supported.

**Breaking:** the message client now refuses to start a session without a verified key-transparency
proof. Integrators upgrading from `1.0.0` must pass `transparency` to `createEnigmMessageClient` and a
`transparencyProof` for every recipient device without an established session. Key-transparency
current-state roots and membership proofs use the event-bound v3 state-node transcript: proof
producers must regenerate them and include `eventPayloadCommitment` and each
`parentEventPayloadCommitment`. Attachments default to an 8 MiB limit (previously 50 MiB); hosts
that need larger files pass `maximumPlaintextBytes` explicitly (up to 128 MiB). Message key packets
now carry account-scoped `a1-` session ids, which earlier clients cannot read: deploy readers first.
Node.js 22.12 or newer is required (previously 20.19): Node.js 20 no longer receives security
fixes.

- EC-PQAI policies are signed by three of five root keys (previously two of four): losing two
  keys still leaves enough to sign, and two stolen keys no longer forge a policy. Clients hold
  exactly five root keys. The driver asks for the policy of its root set (`rootSetId`), so that a
  service can serve two sets while a client release replaces one, and retire the older one
  (`docs/EC-PQAI.md` section 13.4). `tools/ceremony.mjs root-set` prints the identifier.
- Add EC-PQAI, the post-quantum messaging protocol (`docs/EC-PQAI.md`): a Rust core with an
  encrypted device store, sessions set up with X25519, ML-KEM-1024 and FrodoKEM and stepped with
  X25519 and ML-KEM-1024, ML-DSA-87 and Ed25519 identities, device lists checked against a key
  transparency log with witness quorum, history keys and capsules, attachments in chunks, one-shot
  envelopes and device linking. It ships as a JSI binding for iOS and Android, a WebAssembly
  verifier, and the `@enigm/crypto/messaging` client, driver and service API (`docs/MESSAGING-API.md`).
  Before its first release the protocol was reviewed end to end; each finding has a test that
  failed on the earlier code (`docs/SECURITY-ASSESSMENT.md`):
  - Packets kept waiting are limited per sender device (4 sessions of 64 packets up to 64 KiB, 7
    days), so a sender can no longer fill the store with packets for sessions it invents.
  - Nothing is kept or processed from a device that is ignored after a failed setup signature, or
    that was removed from its account.
  - A message, deleted message or detached packet whose setup cannot be checked yet, or that
    needs a step not yet received, is kept and processed later instead of being acknowledged and
    lost, and keeps the time it arrived so that it still expires after 7 days; the core lists
    the sessions it keeps packets for (`waitingSessions`) so that the driver retries them after a
    restart, and `retryDetached` processes kept detached packets.
  - The EC-PQAI JSI binding refuses non-finite, fractional and out-of-range view bounds and
    operation numbers (the defect fixed in the primitive engine's bridge), and runs in Hermes
    under sanitizers in CI and release gates.
  - A short session identifier is an input error instead of a panic.
  - The store path must be absolute, name a file and have no `.` or `..` step.

- Harden the iOS JSI bridge: reject non-finite, fractional, negative and out-of-range
  `byteOffset`/`byteLength` values (NaN previously bypassed the bounds check) and read every
  argument before taking any native pointer, so JavaScript getters cannot detach or shrink a
  buffer already handed to native code. The bounds check is unit-tested under sanitizers in CI.
- Run the shipped JSI binding inside a real Hermes runtime (pinned, checksum-verified React Native
  0.77.3 artifact) with the native engine under sanitizers in CI and release gates; the binding now
  lives in `ios/EnigmCryptoJSI.h`, shared by the TurboModule and the test harness.
- **Breaking:** `createEnigmMessageClient` requires a `transparency` verifier for its log key, and
  `encryptMessage` verifies each new recipient's `transparencyProof` with fresh witness quorum
  (binding `identityKeyId` to `userId`/`deviceId`) before sealing a session. A compromised directory
  can no longer substitute a recipient identity when the host skips verification.
- Address device sessions by both accounts and both devices (`a1-` session ids) and record the
  recipient account, device and identity of each session. Previously sessions were keyed by device
  ids only, so a message to another account's device with a colliding id reused the existing
  session of a different recipient. Packets addressed to another account are rejected; messages
  from device-only sessions stay readable only with an authenticated sender, and peers
  re-establish a session with a prekey once.
- Store witnessed identity trust inside the transparency checkpoint record, written once with the
  checkpoint it was established under. Checkpoint and trust were two writes, so an interruption
  could leave trust without its checkpoint (or the reverse); a trust record without a checkpoint
  now grants nothing. Legacy separate trust records are still read, and a reset first moves them
  under the checkpoint so an interrupted reset stays consistent and can be retried.
- Session transitions return states that own every retained secret: wiping a predecessor state, as
  callers do after each transition, previously zeroed the successor's root, receive-chain and
  skipped-message keys, leaving predictable keys and breaking later decryption.
- Bind key-transparency state nodes and proof paths to exact event payload commitments (v3 node
  transcript), so a later activation of the same key cannot authenticate an older revoked
  account/device binding. A known-answer vector for the v3 node, computed independently, is tested.
- Lower the default attachment limit to 8 MiB and decode legacy UTF-8 base64 attachments without
  whole-payload string copies; a differential test over 400,000 inputs matched the previous decoder.
- npm staging (`publish.yml`) no longer rebuilds the package: it downloads the GitHub release
  tarball, checks `SHA256SUMS`, requires SLSA provenance from `release.yml` for the requested tag
  and commit, and requires the SBOM to equal the SBOM `release.yml` attested before handing that
  exact tarball to npm trusted publishing.
- Update `curve25519-dalek` to 5.1.0 (RUSTSEC-2026-0620, AVX-512 backend on x86_64; the shipped
  iOS aarch64 framework did not use that backend). `cargo audit` now gates CI and releases, and
  every build of a shipped binary (both iOS frameworks, the WebAssembly core and the Android
  libraries) runs cargo with an allowlisted environment (no RUSTFLAGS, RUSTC_WRAPPER or CARGO_*
  variables beyond the compilers and link flags the build script sets itself) and refuses to build
  when a Cargo config file exists in CARGO_HOME, next to the crate or in any ancestor directory;
  `scripts/test-native-build-isolation.sh` proves each case.
- Build every native binary the package declares in the release workflow and refuse to publish a
  tarball without one: both iOS frameworks, the WebAssembly core and the Android libraries for four
  ABIs (pinned NDK 27.1.12297006). Previously only the native engine's framework was built, and the
  package shipped `scripts/build-android-core.sh` and a C++ test harness. `cargo audit` also gates
  `core/Cargo.lock`.
- Update the SQLite bundled in the EC-PQAI core's device store: `rusqlite` 0.41.1 with
  `libsqlite3-sys` 0.39.1 (RUSTSEC-2026-0459, CVE-2026-119375), and its test-only `serde_json` to
  1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).
- Update the native test-only dependency `serde_json` to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650);
  it parses the shared test vectors and is not part of the shipped framework.
- Update the bundled `@noble/ciphers`, `@noble/curves` and `@noble/hashes` to 2.4.0 and
  `@noble/post-quantum` to 0.7.1. Upstream hardening: ECDH and ECDSA reject the identity point,
  DER signature sizes are bounded before parsing, options and arguments are snapshotted against
  later mutation, and secrets are zeroized more thoroughly. Their licenses are unchanged.
- Add `verifySecureStateStoreConformance` and `verifyDeviceKeyStoreConformance`, shipped checks
  that hosts run against production adapters on device (atomic replacement, per-account
  serialization, lock release, ownership of every private key buffer, reservation before
  consumption, idempotent one-time key claims), and
  document the crash, cross-process and backup-restore procedures they cannot cover.
- Document which privacy and security statements this release supports, the claims it does not
  (metadata hiding, anonymity, certification, forward secrecy for recoverable history), and host
  retention and correlation limits.

## 1.0.0 — 2026-11-26 (GitHub release only; superseded by 1.0.1)

- Normalize generated bundles to remove the no-op HMAC clone self-assignment and the
  unreachable engine override left after test-hook tree shaking. Cryptographic source,
  dependency bytes, native binaries and test hooks remain unchanged.

- Add modular core, primitives, protocols, codecs and SDK imports while preserving root exports.
- Add bundled ESM, CommonJS and React Native entry points with internal strict UTF-8 support.
- Add explicit secure-storage/device-key/entropy/transport integration contracts and Enigm V2
  message, attachment, session and transparency clients.
- Persist and enforce authenticated sender attribution for established receive sessions; legacy
  sessions require a matching authenticated bootstrap before attribution migration.
- Select live last-resort bundles while retaining expired private keys for delayed delivery.
- Bound decoded SDK wire objects, message sizes and recipient packet counts before expensive work.
- Reject ambiguous delimiter-bearing SDK protocol identifiers without changing valid wire bytes.
- Count only witness signatures within the configured freshness window for new trust.
- Require witness quorum members to use distinct keys and prevent the log key from satisfying quorum.
- Reject ill-formed UTF-16 at cryptographic identifier boundaries and noncanonical framed suite tokens.
- Resume one-time key consumption with durable session claims after storage or process interruption.
- Authenticate recovery capsules before receive commits and reserve one-time key claims before a
  retained private prekey can create another session.
- Store ML-DSA-65 and ML-KEM-768 private keys as FIPS 204/203 seeds (`mlDsaSeed`, `mlKemSeed`).
  Expanded private keys are rejected with `EnigmKeyError` `KEY_FORMAT_CHANGED` (no migration:
  regenerate); seeds that do not derive the stored public key raise `KEY_MISMATCH`.
- Add a primitive engine boundary with an automatic React Native iOS native engine (Rust,
  synchronous JSI, dynamic framework) behind a known-answer self-test, silent JavaScript fallback
  in production and a development warning. `cryptoBackend()` reports the active engine.
- Cache successful KEM bundle signature verifications by a hash of all verified bytes when the
  JavaScript engine runs; expiry and structure are still checked on every call.
  `clearVerificationCache()` drops the cache.
- Route every primitive (ML-DSA, ML-KEM, Ed25519, X25519, SHA-2, HMAC/HKDF-SHA512, AES-256-GCM)
  through the engine with unchanged rules, including strict Ed25519 (`zip215: false`) and
  X25519 low-order rejection.
- Document participant metadata exposure, history-recovery tradeoffs, runtime constraints and
  remaining prerequisites for publication and production use.

This candidate is not an independently audited stable release. Existing wire versions and
cryptographic transcripts are unchanged for valid supported inputs.
