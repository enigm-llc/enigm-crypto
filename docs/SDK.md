# Portable Enigm SDK

This SDK adds an Enigm V2 integration profile to the existing low-level API.
It preserves message versions 2/3, attachment version 2, stored session version 5,
identity-binding transcripts, session locators and protocol context strings.
An npm package alone does not supply a messaging service: hosts still provide
transport, authentication, secure persistence and trusted log configuration.

```ts
import {
  createEnigmSessionClient, createEnigmDeviceClient, createEnigmMessageClient,
  createEnigmTransparencyVerifier,
} from '@enigm/crypto/sdk';

const sessions = createEnigmSessionClient({ store: secureStore, randomSource });
const device = createEnigmDeviceClient({ store: deviceKeys, randomSource });
const transparency = createEnigmTransparencyVerifier({
  store: secureStore, logPublicKey, origin, witnesses, quorum, fetchConsistencyProof,
});
// The message client refuses to seal a new session without a verified transparency proof.
const messages = createEnigmMessageClient({ sessions, device, randomSource, logPublicKey, transparency });
```

The variables above are host adapters/configuration described in [ADAPTERS.md](ADAPTERS.md).
All factory methods and input/output types are shipped as TypeScript declarations.
`messages.encryptMessage` constructs content ciphertext and per-device key packets;
`messages.decryptMessage` authenticates attribution and content before committing receive state.
Verify a recipient's public identity and its complete transparency proof with
`transparency.verifyIdentity` before using that identity/bundle as a message target.
Identity binding alone does not prove current active membership or witness quorum.
Use trusted configuration, never log keys supplied in an untrusted message.

`device.openSessionEncodedPending` opens without consuming a one-time key. Low-level callers that
persist a session must reserve a stable claim with `reserveOpenedSessionKeyForSession`, write a
durable pending record, then call `consumeOpenedSessionKeyForSession`; the message client implements
this flow. Reservation keeps the private key available for an interrupted same-claim retry while
rejecting a different claim before another session is written. A retry repeats the same reservation
and completes final consumption before the session is used, including for pending records written
by older clients before reservations were introduced. Repeating a reservation after consumption
must also succeed for the same claim.
Completed claims remain as bounded tombstones in the encrypted session record, so retained private
prekeys cannot establish a different session after consumption. These tombstones contain only key
and claim identifiers and are included in exported device-transfer state, which the host must
authenticate and encrypt.
Transfers fail closed while a claim is pending. `consumeOpenedSessionKey` remains only for
lower-level envelope use that does not persist a session.
Session methods also expose recovery, transfer state and group epoch operations.
Persist advancement before acknowledging delivery. Retain private prekeys for delayed delivery
according to the application's lifecycle policy. Hosts must serialize complete receive operations
for each local account as an additional integration control.

```ts
import { encryptEnigmAttachment, decryptEnigmAttachment } from '@enigm/crypto/sdk';
const { encrypted, fileKey } = encryptEnigmAttachment(binaryFile, randomSource);
const recovered = decryptEnigmAttachment(encrypted, fileKey, expectedSha256);
```

Attachments preserve the existing base64-inside-encrypted-payload format and
`enigm-crypto-v2-attachment` context. Send the file key inside an authenticated encrypted
message, never with publicly accessible attachment metadata. Wipe keys and plaintext when done.
Images, audio, video and documents use the same binary attachment API; upload/download and
media presentation remain host responsibilities. Device playback and application integration
have not been verified by these library tests.

See [`examples/sdk.ts`](../examples/sdk.ts) for executable attachment and session examples with volatile
in-memory storage; that storage is unsuitable for production secrets. Root exports and original
protocol capabilities remain available; raw source imports are for library development.

Receive sessions now persist an optional `sessionSenders` map alongside existing version-5
state; this does not change ratchet ciphertext or protocol bytes. Established messages must
match the account/device verified during bootstrap, including recovery reads. Old state lacking
this metadata remains readable by the low-level API, but the message SDK fails closed until
an authenticated historical bootstrap is opened and its root matches the stored session.
Retain the relevant prekey material during migration. If it is unavailable, perform an explicit
verified session re-establishment; never infer identity from the untrusted sender label.
`initializeOrVerifySession` accepts optional sender metadata for migration only after the host
has verified the binding and opened the matching authenticated bootstrap root.


## Message flow

The message client needs a key-transparency verifier for the same log key. For every recipient device
without an established session, supply its identity, signed prekey bundle, `identityKeyId` and full
`transparencyProof`: the SDK verifies the proof with fresh witness quorum and refuses to seal the
session otherwise. Obtain an authenticated sender binding for the exact account/device/identity.
The binding service is trusted for that mapping and knows it; this profile does not conceal
participants from the server.

```ts
const transparency = createEnigmTransparencyVerifier({
  store, logPublicKey, origin, witnesses, quorum, fetchConsistencyProof,
});
const messages = createEnigmMessageClient({ device, sessions, randomSource, logPublicKey, transparency });
const encrypted = await messages.encryptMessage({
  accountId, conversationId, messageId, senderDeviceId, senderBinding, plaintext,
  targets: [{ userId: recipientAccountId, deviceId: recipientDeviceId,
    encodedIdentity, encodedBundle, identityKeyId, transparencyProof }],
});
// Send encrypted through the host's authenticated transport.
const opened = await messages.decryptMessage({
  accountId: recipientAccountId, conversationId, messageId,
  currentDeviceId: recipientDeviceId, expectedSenderUserId: accountId, encrypted,
});
```

Device sessions are addressed by both accounts and both devices (`a1-` session ids), so devices of
different accounts never share a session even when their identifiers collide, and each session
records the recipient account, device and identity it was sealed to; reusing it for a different
identity is refused. `needsMessageSession(accountId, conversationId, senderDeviceId,
recipientDeviceId, recipientAccountId)` reports whether a target needs prekey material and a proof;
without `recipientAccountId` it always answers `true`. Packets for another account are rejected.
Messages from sessions created before this scheme (device-only ids) remain readable only with an
authenticated sender; new messages always use account-scoped sessions, so existing peers re-establish
a session with a prekey once.

This is an integration outline: adapter variables are deliberately host-supplied. For a complete
runnable example with volatile stores, generated keys and a simulated log and witness, use
[`examples/messages.ts`](../examples/messages.ts). Production must obtain proofs from its
authenticated transparency service and independently operated witnesses. Serialize full encrypt/receive operations where native
prekey lifecycle can overlap, and do not acknowledge delivery until persistence succeeds.

## State, groups and recovery

`sessions.initializeSession` accepts an already authenticated shared root. `encrypt` advances the
outgoing ratchet; `decryptAndCommit` commits received advancement only after the supplied content
validation callback succeeds. Group methods create/rotate epochs and encrypt/decrypt payloads;
roster authorization and distribution of epoch secrets remain host responsibilities.

`exportTransferState` and `importTransferState` transfer sensitive session/group/history state,
validate bounded records and reject conflicting existing state. Protect this export under an
authenticated encrypted device-transfer protocol; never put its serialized plaintext in a QR,
log or server-readable object. Deleting state loses recovery/rollback protection and is explicit.

Recovery is intentional: the SDK can read historical messages again, including previously consumed
ratchet counters, using retained recovery material. It does not promise ratchet-only historical
forward secrecy or application-level delivery replay rejection. Compromise of retained session
or recovery state may expose earlier messages. The host must deduplicate new deliveries and
separate history reads from delivery events, notifications and side effects.

See [adapter limits and freshness](ADAPTERS.md) and [privacy boundaries](PRIVACY.md). Invalid UTF-8,
identity attribution, ciphertext, persistence and transparency checks must fail closed. Error codes
are machine-readable through `KeyTransparencyErrorEnigmV2.code`; do not treat a failure as permission
to retry with an unverified key or reset state.
