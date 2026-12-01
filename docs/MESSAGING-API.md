# Messaging API

The messaging part of the library runs in a native core (`core/`, Rust). The
TypeScript layer in `src/messaging` only encodes calls and decodes results;
it holds no key and makes no protocol decision.

```
application
    |  MessagingClient (TypeScript, typed)
    |  Bridge.call(operation, bytes)
native module (iOS, Android)
    |  ecpqai_call (C, core/include/ecpqai.h)
core (Rust): sessions, messages, history, device lists, policy,
             transparency, encrypted store
```

## What the application provides

- **A bridge.** An object with `call(operation, input)` that passes the bytes
  to `ecpqai_call` in the native module and returns the result, or throws an
  `EcPqaiError` with the status.
- **A directory and a storage key.** The core keeps one SQLite file. Every
  record in it is encrypted under a key derived from the 32-byte storage key,
  which the platform seals with its hardware key and opens once per unlock.
- **A device secret.** At least 32 random bytes created once and kept with
  the storage key. The core mixes it into every random value it draws from
  the operating system.
- **The generation.** Every call that changes state returns a number. The
  application writes it next to the storage key before it lets anything the
  call produced leave the device, and passes it back when it opens the
  store. A store that is behind that number was restored from a copy:
  `open` reports it, sending is refused, and `recoverFromRestore` says which
  sessions to create again.
- **The network.** The core produces and consumes bytes. Fetching device
  lists, keys, proofs, objects and packets, and uploading what a call
  returns, is the application's work.

## Order of calls

Sending:

1. `usePolicy`, `useCheckpoint` when new ones are available.
2. `acceptList` with the entries and the proof of each account;
   `acceptKeys` with the published keys of each device.
3. `prepareSession` for devices without a session. This is done ahead of
   need, on a schedule, never when a conversation is opened.
4. `send`. Note the generation, then upload the object, the packets and the
   capsule.
5. `accepted` when the service confirms the packets of a device.
6. `sendRemaining` for the devices listed in `missing`, once their sessions
   exist.

Receiving:

1. `receive` for each packet of the queue. The status `waiting` means the
   core kept the packet; call `retry` after later packets of that sender.
2. Acknowledge the packet with the capsule that `receive` returned.
3. Act on the returned actions: fetch a list or keys again, or show an alert.
   After an alert the core refuses to send until `clearAlert`.
4. `read` when the content is shown; `forget` afterwards. `readHistory`
   opens older messages from their capsules.

Regularly: `maintenance` (publish the keys it returns; rotate the history
key if it says so), and `checkOwnAccount` once a day.

## Statuses

| Status | Meaning |
| --- | --- |
| `input` | A length or a field is outside what is allowed |
| `rejected` | Authentication failed: a signature, a tag, a hash or a proof |
| `key-mismatch` | A private key does not match the public key stored with it |
| `waiting` | Cannot be processed yet; kept, to be tried again |
| `state` | Not allowed now: no policy, an alert, a restored store, no session |
| `storage` | The store could not be read or written |
| `failed` | The call could not run at all |

## Wire format

Arguments and results are lists of byte strings, each preceded by its length
as a 32-bit big-endian integer. A number is eight bytes, big-endian. A flag
is one byte, 0 or 1. An absent value is an empty field. A list is such a
framed list inside one field. A device is two fields: account identifier and
device identifier. Times are milliseconds since the Unix epoch.

| Operation | Arguments | Result |
| --- | --- | --- |
| 1 identity key id | identity key | identifier |
| 2 verify signature | identity key, purpose, message, signature | flag |
| 3 verification code | first entry hash of each account | sixty digits |
| 4 policy accept | signed policy, root keys (list), held serial, time | policy, serial, expiry |
| 5 checkpoint verify | note, policy, time | origin, size, root |
| 6 device list verify | entries (list of entry and signature) | era, seq, head, first entry hash, devices (list of device identifier and identity key) |
| 7 identity public key | identity seeds (64 bytes) | identity key |
| 8 sign | identity seeds, purpose, message, 32 random bytes | signature |
| 9 setup key create | identity seeds, private part (208 bytes), account, device, serial, valid from, valid until, 32 random bytes | key, signature |
| 10 envelope seal | identity seeds, recipient identity key, recipient key, its signature, context, payload, time, 204 random bytes | envelope |
| 11 envelope sender | own identity key, own key, its private part, context, envelope, time | sender key identifier, transcript |
| 12 envelope open | the same, then the sender's identity key | sender key identifier, transcript, payload |
| 100 create | path, storage key, known generation, device secret, account, time, era, head of the previous era | device, entry, signature, setup key, signature, receive key, signature, generation |
| 101 join | path, storage key, known generation, device secret, account, time | device, identity key, setup key, signature, receive key, signature, generation |
| 102 open | path, storage key, known generation, device secret, account, device | restored, generation |
| 103 close | | |
| 104 state | | generation, restored, account, device, identity key |
| 110 maintenance | time, queue empty | receive key, signature, setup key, signature, rotate history, policy expired, generation |
| 111 accept policy | signed policy, root keys, time | generation |
| 112 accept checkpoint | note, consistency proof (hashes), time | generation |
| 113 accept list | account, entries, proof or empty | new era, added devices, removed devices, generation, era rejected |
| 114 accept keys | device, setup key, signature, receive key, signature, time | generation |
| 115 recipients | accounts (list) | devices (list) |
| 116 prepare session | device, time | transcript, generation |
| 117 send | conversation, accounts, retention, content type, sent at, body, time | object, content hash, message, packets (list of device and packet), missing devices, capsule, generation |
| 118 send remaining | conversation, message, devices | packets, generation |
| 119 accepted | device, epoch | generation |
| 120 receive | device, conversation, message, content hash, packet, known account, time | retention, capsule, new, generation, actions |
| 121 receive detached | device, packet, time | notice, extra, actions, generation |
| 122 retry | device, first eight bytes of the packets, time | list of conversation, message, content hash, retention, capsule; generation |
| 123 read | object, conversation, message, device | content type, sent at, body |
| 124 read history | object, capsule, conversation, message, device | content type, sent at, body |
| 125 late capsule | conversation, message, device | capsule, generation |
| 126 forget | conversation, message, device | generation |
| 127 receive deleted | device, content hash, packet, time | generation |
| 130 link code | time | code, generation |
| 131 link offer | code, identity key, setup key, signature, time | device, packet, transcript, generation |
| 132 link accept | device, offer, entries, setup key, signature, time | packet, digits, generation |
| 133 link digits | device, answer, code, identity key, transcript of the offer, time | digits, generation |
| 134 link finish | device, identity key, time | entry, signature, packets (list, in order), generation |
| 135 remove device | device identifier, time | entry, signature, generation |
| 140 rotate history | | packets, new epoch, check, link, generation |
| 141 confirm history | epoch, check, time | generation |
| 142 verification | account | code to show, sixty digits, time the contact's device list began |
| 143 verify scanned | code | account, packets for the user's other devices, generation |
| 144 set verified | account, flag | packets for the user's other devices, generation |
| 145 is verified | account | flag |
| 146 export verified | | marks |
| 147 import verified | marks | generation |
| 150 alerted | | reason or empty |
| 151 clear alert | | generation |
| 152 recover from restore | | devices, generation |
| 153 check own account | proof | |
| 154 ask for session | device, session identifier, time | packet or empty, generation |
| 155 empty account | | packets, new epoch, check, generation |
| 156 account emptied | epoch, check, time | generation |
| 160 file encrypt | data, file identifier, salt, file key | header, commitment, chunks (list), chunk list, file hash |
| 161 file decrypt | file key, header, commitment, chunks, chunk list, file hash | data |

A proof is seven fields: last event, map root, inclusion path (hashes), map
value, left child, right child, and the ancestors as a list of key, value,
sibling and a flag that says whether the path continues to the right.

An action is a list whose first field is one byte: 1 fetch the device list of
the account that follows; 2 fetch the keys of the device that follows;
3 alert, with its reason.

A notice is 0 nothing, 1 session dropped, 2 link offer, 3 link accept (the
extra field is the transcript of the offer), 4 history key, 5 verified
contacts received from another device of the account.

## Building the core

```sh
cargo build --release --manifest-path core/Cargo.toml
```

produces `libecpqai_core` as a static and a dynamic library. The dynamic
library exports only `ecpqai_*` and the `enigm_*` primitives; SQLite and the
FrodoKEM reference code are inside it and not visible to the application.
Ship the dynamic library, so that the application's own SQLite is never
mixed with the one in the core. The `enigm_*` functions are the same code as
in the primitive engine's own library; while both libraries ship, the
application links that one first.

`ecpqai_call` must run on a thread with a large stack: the post-quantum
algorithms keep several hundred kilobytes there, more than the 512 KB that
secondary threads get on Apple platforms. The binding in `cpp/` runs every
call on a worker thread created with 8 MB; anything else that calls the C
interface directly has to do the same.

```sh
npm run check:constant-time    # Clang, x86-64 and ARM64, every optimisation level
npm run test:jsi-binding       # macOS: the binding in Hermes, with sanitizers
```

### Without a device

Operations 1 to 12 need no device and no store: verification, identities and
one-shot envelopes. Built with the feature `frodo` alone, the core contains
only them and compiles to WebAssembly:

```sh
npm run build:wasm-core        # wasm/ecpqai-verify.wasm, needs Clang
```

```ts
import {Envelopes, wasmBridge} from '@enigm/crypto/messaging';

const core = new Envelopes(await wasmBridge(bytesOfTheWasmFile));
const list = await core.verifyDeviceList(entries);
const envelope = await core.seal(seeds, recipientIdentity, recipientKey, context, payload, Date.now(), random(204));
```

This is what a browser or a server uses to check device lists, policies and
checkpoints, and to exchange envelopes. In a browser the caller holds the
private keys and supplies random bytes from `crypto.getRandomValues`. It
cannot hold a session; every operation from 100 answers `input`.

Without any feature the core only verifies (operations 1 to 8).

Tests of the TypeScript layer run the core as a separate process:

```sh
cargo build --release --example bridge --manifest-path core/Cargo.toml
npm test
```
