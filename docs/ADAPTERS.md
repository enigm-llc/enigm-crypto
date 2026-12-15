# Host adapter contracts

## Entropy

Supply an OS-backed `RandomSource(length): Uint8Array` returning exactly that many fresh
secure random bytes. The runtime must also expose an OS-backed `crypto.getRandomValues`
for Noble curve scalar blinding. This requirement remains even with explicit random sources.
Compiled package imports do not require TextEncoder, TextDecoder or Buffer and do not install them.
Deterministic entropy is suitable only for tests. Failure to supply secure entropy fails closed.

## SecureStateStore

`read`, `write` and `delete` operate on opaque serialized records. Writes must atomically
replace one record. `exclusive(accountId, operation)` must serialize operations by account
across all SDK clients using that store, and across processes when they share records.
The same lock must not be recursively acquired. Namespace different SDK record keys in the
adapter as needed. Session records pass the raw local account ID to read/write; the host adapter maps it
to its secure platform label. Transparency uses
`checkpoint:` and `trust:` labels. A mobile migration must explicitly map existing Keychain
labels and import existing serialized state. Platform-specific migrations are host responsibilities.

Use encrypted platform storage with appropriate device/account access controls. Never log
serialized state, recovery keys or private keys. Errors must reject, rather than report a
successful write. A storage outage must not silently reset trust or sessions. Transparency
stores each account's accepted checkpoint and its witnessed identity trust in one `checkpoint:`
record, written in a single operation. Legacy `trust:` records are still read when the checkpoint
carries no trust, and are migrated into the checkpoint and removed on reset; a `trust:` record
without a checkpoint grants nothing. Deleting trust is an explicit reset and removes prior rollback
protection.

## DeviceKeyStore

`load(accountId)` returns the private identity plus private KEM bundles with `lastResort` flags.
Return fresh independently owned byte buffers, because the SDK wipes its copies after use.
Do not return references to the adapter's persistent or shared in-memory keys.
`consume(accountId, keyId)` atomically consumes a one-time bundle for lower-level envelope use.
Messaging adapters must also implement `reserveForSession(accountId, keyId, claimId)` and
`consumeForSession(accountId, keyId, claimId)`. Reservation atomically records the stable claim
without making the private key unavailable; final consumption happens only after the session is
durable. Both operations succeed when the same claim is retried, including reservation after
consumption, and reject every different claim for that key. Consumption requires a matching
reservation; journal recovery repeats reservation before consumption so pending records from
older clients can resume. Retain the authoritative claim tombstone
for at least as long as the key can appear in delayed messages or migrated state. The message SDK
fails closed when either capability is absent. Its durable session journal resumes an ambiguous
write or process interruption before the session can be used, and its encrypted session record
retains a bounded copy of completed key/claim identifiers to reject reuse before another session
is committed. Last-resort bundles are not consumed.
Serialize complete receive operations by local account as an additional host-side control.

## Adapter conformance

Before enabling messaging, run the shipped checks against the production adapters, on each target
device and OS version, from the app's own test build, using a disposable account and namespace:

```ts
import {
  verifySecureStateStoreConformance, verifyDeviceKeyStoreConformance,
} from '@enigm/crypto/sdk';

await verifySecureStateStoreConformance(secureStore, { namespace: 'enigm-conformance' });
await verifyDeviceKeyStoreConformance(deviceKeys, { accountId: 'enigm-conformance' });
```

They reject with `AdapterConformanceError` (whose `report` lists every failed check) when records
are lost, truncated or merged, `exclusive` lets operations for one account overlap or loses
read-modify-write updates, a failed operation keeps the lock, wiping any private key of one load
(identity or bundle, as the SDK does after use) changes another load or the stored keys,
`consumeForSession` accepts a key without a matching reservation, or session claims are not
idempotent and exclusive. The device
check claims and consumes one one-time key of that account.

These checks run in one process and cannot prove the remaining properties. Verify them on device
and keep the evidence with each release:

- **Crash atomicity:** terminate the app (and power-cycle the device) repeatedly while it writes
  large session records; every record afterwards must parse and equal either the old or new value.
- **Cross-process locking:** when an extension (notification service, share extension) shares the
  records, run conflicting operations from both processes and confirm `exclusive` serializes them.
- **Backup and restore:** session, trust and key records must not be restored onto a device from a
  backup or another device, which would roll back ratchets and transparency checkpoints. On iOS use
  Keychain items with a `…ThisDeviceOnly` accessibility class (or files excluded from backup and
  protected with complete file protection); on Android exclude them from Auto Backup and device
  transfer. After a restore, the app must re-establish sessions and trust explicitly.
- **No duplicates after a crash:** interrupt receives between decrypt and acknowledgement and confirm
  each delivery is processed once and no one-time key is used by two sessions.

## Transparency and transport

Pin a trusted base64 Ed25519 log key, checkpoint origin, named witness keys and quorum.
`fetchConsistencyProof(from, to)` returns `{version:1, oldSize, newSize, proof}`; the library
validates sizes, hashes, canonical encodings and the proof before accepting advancement.
The host network adapter must bound response size before parsing, enforce a timeout,
authenticate transport and honor cancellation. The library accepts an already-parsed value
and cannot impose network response limits. No URL, authorization token or backend client is
embedded in the SDK. The message SDK verifies the full identity proof before establishing a session.

## Input limits and identifiers

The message SDK defaults to 1 MiB of plaintext (`maximumMessageBytes`, configurable from
1 byte through 32 MiB), a 16-byte AEAD tag and at most 100 recipient packets. Device SDK public
objects are limited to 32 KiB decoded and conventional envelope frames to 2 MiB decoded.
Encoded sizes are checked before base64 allocation. A fixed-size content-key packet uses
32-byte chain identifiers, 12-byte nonces and at most 48 ciphertext bytes. The lower-level
base64 decoder accepts an optional decoded-byte limit; callers of low-level APIs remain
responsible for choosing appropriate bounds.

SDK conversation, device and message identifiers must be nonempty, at most 256 UTF-16 code
units, and contain neither `:` nor `|`. Existing V2 locators/contexts concatenate identifiers
with these delimiters; allowing them in identifiers creates ambiguous tuples. Use canonical
opaque identifiers and preserve their exact bytes. Low-level protocols accept arbitrary byte
contexts, so callers must frame their own identifiers unambiguously.

All SDK identifiers, including local account IDs and historical device IDs, must be well-formed
Unicode scalar strings. Unpaired UTF-16 surrogates are rejected before account storage is accessed
or identifiers enter cryptographic contexts. Valid supplementary characters are preserved without
normalization. The general-purpose UTF-8 encoder retains its TextEncoder-compatible replacement
behavior for ordinary text; it is not an identifier validator.

Attachments are fully buffered and have base64 expansion. The host must cap files and responses
before loading/parsing; avoid converting an unbounded remote object into a JavaScript string.
The SDK cannot prevent allocations already performed by the network adapter or JSON parser.

## Witness freshness and continuity

Set `maximumWitnessAgeSeconds` to a positive integer matching the deployment's checkpoint
refresh/revocation policy; the default is 86,400 seconds. Only signatures within that window
count toward the configured witness quorum for new identity trust. Clock accuracy matters;
low-level verification also rejects timestamps more than 300 seconds in the future.

Previously witnessed identities may continue without a current quorum to preserve the explicit
witness-outage behavior. A result with `quorumMet: false` is continuity, not a fresh revocation
check. Require `quorumMet: true` and an authenticated recent head when an operation requires
current status. Reject a zero quorum for production policy unless an independently reviewed
alternative trust mechanism is deliberately used. Consistency/inclusion prove relationships
between supplied checkpoints, not that a checkpoint is globally latest.

### Required current witness evidence

`createEnigmMessageClient` requires a `transparency` verifier whose `logPublicKey` equals the
client's. Before sealing any new device session, `encryptMessage` calls `verifyIdentity` with
`requireFreshWitnesses: true` on the target's `transparencyProof`, binding `identityKeyId` to the
target's `userId` and `deviceId`; the sealed identity must then carry exactly that key id and sign
the prekey bundle. A target without a proof, a stale or quorumless proof, or a proof for another
account, device or key is rejected before any session state is written. Established sessions keep
the identity verified at bootstrap and need no new proof.

Call `verifyIdentity` with `requireFreshWitnesses: true` yourself before other membership changes.
This requires a positive witness quorum and rejects stale prior-trust continuity before
persisting a checkpoint. Configure at most 15 witnesses. A zero quorum is only a development policy
and cannot satisfy this stricter operation. Fresh evidence still does not prove a globally latest head:
obtain proofs from an authenticated transparency service and treat witness freshness as the bound on
how stale an accepted head can be.

### Buffered attachment bounds

Attachment functions accept `EnigmAttachmentLimits` as the third encryption argument and fourth
decryption argument. `maximumPlaintextBytes` defaults to 8 MiB, with an explicit maximum of 128 MiB.
Keys and nonces have fixed decoding bounds; ciphertext expansion is bounded, and recovered legacy
base64 is decoded directly from UTF-8 bytes without whole-string replacement or canonical re-encoding.
Hosts must bound downloaded files before reading or parsing them. Larger historical files require an
explicit, separately reviewed limit; wire bytes for supported files are unchanged.

### Directional limits and binary attachment streams

Set `maximumSendBytes` and `maximumReceiveBytes` independently. Each overrides
`maximumPlaintextBytes` for its direction, falling back to 8 MiB when neither is
provided. The configuration ceiling is 128 MiB. Test actual memory and native
engine capacity before raising limits. Native v2 caps the file at 48 MiB because
the inner base64 text must fit the 64 MiB AES-GCM input limit. Larger native
transfers require the stream API and a compatible reader. An application can allow larger historical
reads without changing its send policy. Enforce download limits before buffering.

The optional v3 functions `encryptEnigmAttachmentStream(size, read, sink, randomSource, limits)`
and `decryptEnigmAttachmentStream(fileKey, read, sink, limits)` process binary records.
Keep using the v2 functions for historical envelopes. Require explicit reader
support before sending v3. Never retry a rejected v3 record as a legacy envelope.
Use an OS-backed cryptographic random source. Deliver the returned base64 file key
and format through an authenticated, confidential channel.

The reader returns up to the requested number of bytes, or null at EOF. The sink
writes to private temporary storage. Consume or copy each view before resolving
`write`. Only `commit` makes a file visible, atomically. On failure `abort` must
remove staging data. Clean up orphaned staging files after a crash. Neither
reader nor sink should accumulate the entire file in memory.

The wire starts with byte 3 and the big-endian uint32 plaintext size. Split into
256 KiB records with one final short record if needed. An empty file has one
authenticated empty record. Each record carries a 12-byte random nonce, ciphertext
and 16-byte tag from the content cipher under the fresh file key. The context is
the UTF-8 string `enigm-attachment-stream-v3` followed by the total plaintext size
and zero-based record index as big-endian uint32 values. Bound transport bytes to
`5 + size + 28 * max(1, ceil(size / 262144))`. The decoder requires exact EOF.
