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
   core kept the packet. After later packets of that sender, and once its
   list has been fetched, call `retry` and then `retryDetached` for each
   session `waitingSessions` gives, until neither brings anything: the core keeps the packets across restarts, so the application
   does not have to remember them. At most 4 sessions per sender device keep
   packets, each at most 64 of up to 64 KiB for 7 days; past that, `receive`
   answers `rejected`.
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
| 6 device list verify | entries (list of entry and signature) | era, seq, head, first entry hash, devices (list of device identifier and identity key), account, previous era head of the first entry |
| 7 identity public key | identity seeds (64 bytes) | identity key |
| 8 sign | identity seeds, purpose, message, 32 random bytes | signature |
| 9 setup key create | identity seeds, private part (208 bytes), account, device, serial, valid from, valid until, 32 random bytes | key, signature |
| 10 envelope seal | identity seeds, recipient identity key, recipient key, its signature, context, payload, time, 204 random bytes | envelope |
| 11 envelope sender | own identity key, own key, its private part, context, envelope, time | sender key identifier, transcript |
| 12 envelope open | the same, then the sender's identity key | sender key identifier, transcript, payload |
| 20 log hashes | account, era, seq, entry hash, first entry hash | map key, event, map value |
| 21 log leaf | event, map root | leaf hash |
| 22 log tree root | leaf hashes, joined | root |
| 23 log inclusion proof | leaf index, leaf hashes | proof, joined |
| 24 log consistency proof | earlier size, leaf hashes | proof, joined |
| 25 log map root | entries sorted by key (list of key and value) | root |
| 26 log map proof | entries, key | value, left neighbour, right neighbour, ancestors (list of key, value, sibling, side) |
| 27 log sign checkpoint | log identity seeds, origin, size, root, 32 random bytes | signed note, verifier key of the note line, log identity key |
| 28 log witness answer | origin, size, root, witness name, its keys (list of type and key), answer | accepted lines (list of type and line), lines ignored |
| 29 account proof verify | size, root, account, era, seq, entry hash, first entry hash, proof | |
| 30 root public key | root key seeds (160 bytes) | root key |
| 31 root sign policy | root key seeds, policy, 32 random bytes | signature |
| 32 policy encode | serial, issued, expires, write suites, read suites, minimum version, deep step days, log keys (list of origin, key, not before, not after), witnesses (list of name, operator, type, key), quorum, post-quantum quorum, both quorum | policy |
| 33 policy assemble | policy, signatures (list of root index and signature) | signed policy |
| 34 published key verify | kind (1 setup key, 2 receive key), identity key, key, signature | account, device, serial, valid from, valid until, key identifier |
| 35 object inspect | object | conversation, message identifier, sender account, sender device, retention, content hash |
| 36 log node hash | left, right | hash |
| 37 log map node | key, value, left or empty, right or empty | hash, priority of the key |
| 38 membership inspect | entry, signature | conversation, seq, previous entry hash, signer account, signer device, time, entry hash, changes (list) |
| 100 create | absolute store path, storage key, known generation, device secret, account, time, era, head of the previous era | device, entry, signature, setup key, signature, receive key, signature, generation |
| 101 join | absolute store path, storage key, known generation, device secret, account, time | device, identity key, setup key, signature, receive key, signature, generation |
| 102 open | absolute store path, storage key, known generation, device secret, account, device | restored, generation |
| 103 close | | |
| 104 state | | generation, restored, account, device, identity key |
| 110 maintenance | time, queue empty | receive key, signature, setup key, signature, rotate history, policy expired, generation |
| 111 accept policy | signed policy, root keys, time | generation |
| 112 accept checkpoint | note, consistency proof (hashes), time | generation |
| 113 accept list | account, entries, proof or empty | new era, added devices, removed devices, generation |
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
| 127 receive deleted | device, content hash, packet, known account, time | generation, actions |
| 128 waiting sessions | device, time | list of the first eight bytes of each session with packets kept |
| 129 retry detached | device, first eight bytes of the packets, time | list of notice, extra, actions; generation |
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
| 157 prove device | challenge | signature, identity key |
| 160 file encrypt | data, file identifier, salt, file key | header, commitment, chunks (list), chunk list, file hash |
| 161 file decrypt | file key, header, commitment, chunks, chunk list, file hash | data |
| 170 membership sign | conversation, changes (list), time | entry, signature |
| 171 membership accept | conversation, entries (list of entry and signature), time | applied, seq, actions, generation |
| 172 membership | conversation | held, seq, entry hash of the last entry, forked, members (list of account and administrator flag), former members (list) |
| 173 membership observe | conversation, seq, first 16 bytes of an entry hash | 0 same, 1 behind, 2 fork |
| 174 membership forget | conversation | generation |

A proof is seven fields: last event, map root, inclusion path (hashes), map
value, left child, right child, and the ancestors as a list of key, value,
sibling and a flag that says whether the path continues to the right.

An action is a list whose first field is one byte: 1 fetch the device list of
the account that follows; 2 fetch the keys of the device that follows;
3 alert, with its reason.

A membership change is a list of three fields: one byte for the action (1
add, 2 remove, 3 role), the account, and one byte for the role (0 member,
1 administrator; 0 for a removal). Operation 117 refuses, with `rejected`, an
account that the membership chain held for the conversation does not make a
member, and with `state` a conversation whose chain has forked or does not
include this account (EC-PQAI section 8.7).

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
npm run build:android-core     # Android libraries, needs ANDROID_NDK_HOME
```

### Without a device

Operations 1 to 37 need no device and no store: verification, identities,
one-shot envelopes, and what a service and its administrators do (the log,
checkpoints, witness answers, root keys and policies). Built with the feature `frodo` alone, the core contains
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

### Talking to the service

`ServiceClient` is the service API as typed calls. It holds no state and no
key: the application gives it a function that sends one request, with
whatever authentication the deployment uses.

```ts
import {MessagingClient, ServiceClient} from '@enigm/crypto/messaging';

const api = new ServiceClient((operation, body) => post(`${base}/${operation}`, body));

const sent = await client.send(conversation, accounts, content, Date.now());
await api.putObject(sent.object, accounts);
await api.putPackets(sent.messageId, sent.packets);
if (sent.capsule) await api.putCapsule(sent.messageId, sent.capsule);

for (const item of await api.queue()) {
  const received = await client.receive({...item, knownAccount: true}, Date.now());
  await api.acknowledge(item.reference, received.capsule);
}
for (const report of await api.acceptances()) await client.accepted(report.device, report.epoch);
```

An item without a message identifier goes to `receiveDetached`, which keeps
it like a message packet when it has to wait; one marked
as deleted goes to `receiveDeleted`, which does the same, since the setup it
may carry is needed by every later packet; `retry` processes it later.

### The driver

`MessagingDriver` runs the protocol for a device in the order above, so an
application does not have to: it keeps the policy and the checkpoint
current, learns accounts from the log, sends (making the sessions that are
missing), empties the queue, and does the upkeep. The application gives it
time, its root keys, a place for the generation and two small values, and
where events go. A 1.0.1 `DriverHost` works unchanged. New callers may use
`DriverOptions` and omit the legacy `knows` hint. By default the rolling
60-second window admits 12 units per device and at most 8 from one sending
account. Override `receiveBudget` with positive integer `windowMs`, `perDevice`
and `perAccount` based on measured rotation and reconnect traffic. Use one serialized driver and durable, device-scoped storage. Each
delivery or retry round costs one unit. On `ReceiveDeferred`, schedule another
pump at `retryAt` (milliseconds since epoch). A deferred delivery remains on
the service. The driver journals deferred retries per peer and continues with
other eligible peers on the same page. It leaves new work on the service when
128 peers are pending. Apply independent admission at the service and to direct core
calls outside the driver. Legacy account hints do not grant an exemption.

`pump` keeps every call into the core serialized and overlaps only service
requests that do not depend on each other. It asks for `acceptances` while it
works on the queue. The service hands each report over once, so the driver
writes the reports to durable storage (`accepted-reports`) as soon as they
arrive and removes each one only after the core recorded it, after the queue,
also when the queue stopped. Reports left there by a failure or by a process
that ended are recorded by the next pump; recording one twice is harmless, and
one for a device without a session, or a record that does not decode, leaves
the journal.

The journal cannot cover the moment before its own write. `acceptances/take`
hands each report over once: between the service's answer and the journal
write, a report exists only in memory. If that write fails, the pump records
the reports from memory and still rejects with the write's error. If the
recording fails too, or the process ends before the write, the reports are
lost, and the pump (when it runs to the end) reports every failure. The same
interval existed when the reports were recorded straight after the request.
What a lost report costs, as the core reads it: the sender keeps adding the
session setup or step to its packets for that device, and it cannot start the
session's next epoch (`Sender::step` refuses while a setup or step is
unaccepted), until a later report for the same epoch arrives. The service
produces one each time that device processes one of these packets. That wait
has no guaranteed bound: if the device processes no further packet, the epoch
is not rotated and the setup or step keeps being sent. This does not by itself
lose messages, and recovery is not guaranteed unconditionally. Closing the
interval needs a two-step service operation (read, then confirm) and is left to
a protocol change; the wire format is unchanged.

A host should log a failed pump without sensitive data and schedule the next
one: at `retryAt` for a `ReceiveDeferred` (also when it carries other failures
as its `cause`), and with backoff otherwise. The SDK reports the failures; it
cannot make the host act on them.

A report leaves the journal without being recorded only when the core's answer
is final: `input` (a report it cannot read, or a session record it cannot read,
which only a new session with a new epoch replaces), or `state` from an open
client (no session to that device any more). A client that is not open also
answers `state`; the driver checks it and keeps the report. Storage failures
(`storage`) and anything else keep the report for the next pump. For each message it
sends the acknowledgement and asks for the object at once. When both have
settled it keeps the serial order: a failed acknowledgement stops the message;
after a successful one, the core's actions run before the object is checked,
so a failed object never drops them. When more than one thing stops a pump, a
`ReceiveDeferred` from the queue is still what it throws, with the other
failures as its `cause`; otherwise it rejects with an `AggregateError` whose
errors keep that order, the queue's first. `queue/get` answers with up to `QUEUE_PAGE` (200) items, and a
service gives the full page when it holds that many: the pump stops at a short
page instead of asking for an empty one. What arrives afterwards waits for the
next pump, on a push or a timer.

```ts
import {MessagingDriver} from '@enigm/crypto/messaging';

const driver = new MessagingDriver(client, api, {accountId, deviceId}, {
  now: () => Date.now(),
  roots,
  saveGeneration: generation => keychain.write('generation', generation),
  load: name => settings.get(name),
  save: (name, value) => settings.set(name, value),
  receiveBudget: measuredDeviceLimits,
  onMessage: message => inbox.add(message),
  onListChange: (accountId, change) => chat.systemMessage(accountId, change),
  onAlert: reason => alerts.show(reason),
});

await driver.learn(contact);                 // when a contact is added, and on a schedule
await driver.send(conversation, [contact], content);
await driver.pump();                         // on start, on a push, on a timer
await driver.maintain(true);                 // daily, and after the queue is empty
```

Conversations with more than two accounts have a membership chain (EC-PQAI
section 8.7). `changeMembership` signs a change, appends it and accepts it,
signing again on top of the chain if another administrator wrote first;
starting a conversation, the first change adds this account as an
administrator. `syncMembership` fetches the entries the device lacks and the
device lists of their signers. Inside the content of each message to such a
conversation, give the `seq` of the chain and the first 16 bytes of its head;
a receiver passes them to `observeMembership`, which fetches a newer chain and
reports a fork through `onMembershipFork`. After a fork the core sends nothing
to the conversation. When a packet is processed, show its content only if the
sender's account is, or was, a member of the chain held.

```ts
await driver.changeMembership(conversation, [
  {kind: 'add', accountId: self.accountId, role: 'administrator'},
  {kind: 'add', accountId: contact, role: 'member'},
]);
const chain = await driver.syncMembership(conversation);
const members = chain?.members.map(member => member.accountId) ?? [];
await driver.send(conversation, members, content);
```

`bind(deviceRowId)` ties the device to the signed-in session with
`proveDevice`. Linking a device and scanning a verification code stay calls
of `MessagingClient`, because the user takes part in them.

### For a service

`LogOperator` builds the key transparency log and `PolicyAuthority` signs the
policy. Neither keeps state: the service stores leaves and map entries and
passes them in.

```ts
import {LogOperator, PolicyAuthority, wasmBridge} from '@enigm/crypto/messaging';

const core = await wasmBridge(bytesOfTheWasmFile);
const log = new LogOperator(core);

const hashes = await log.hashes({accountId, era, seq, entryHash, firstEntryHash});
leaves.push(await log.leaf(hashes.event, await log.mapRoot(map)));
const root = await log.treeRoot(leaves);
const {note} = await log.signCheckpoint(logSeeds, origin, leaves.length, root, random(32));

// What a witness returns is checked before it is stored. Every line it sent
// under a key of the policy is kept, one per signature type.
const taken = await log.witnessAnswer({origin, size: leaves.length, root}, name, keys, answer);
const published = note + taken.lines.map(item => item.line + '\n').join('');

const authority = new PolicyAuthority(core);
const policy = await authority.encode(fields);
const signed = await authority.assemble(policy, [
  {root: 0, signature: await authority.sign(firstHolderSeeds, policy, random(32))},
  {root: 2, signature: await authority.sign(secondHolderSeeds, policy, random(32))},
  {root: 4, signature: await authority.sign(thirdHolderSeeds, policy, random(32))},
]);
```

A service that stores membership chains reads each entry with
`Verifier.inspectMembershipEntry` before appending it (operation 38): the
conversation, the position, the previous entry hash and the signing device.
It appends an entry only if its previous entry hash is that of the last entry
it holds, answers 409 otherwise, and keeps the entry hash. It cannot check
the signature without the signer's device list; members do.

`membership/get` answers with up to `count` entries from `fromSeq`
(`MEMBERSHIP_PAGE`, 100, per request). A service gives the full page when it
holds that many entries: the driver keeps asking until a page comes back
short, then accepts every entry at once, because an entry of a removed device
counts only with a later administrator's entry in the same acceptance. A
client fetches at most `MEMBERSHIP_ENTRIES_MAX` (10,000) entries of a chain.

Root key seeds are held offline by their holders: five keys, of which
three sign each policy. `sign` runs where the holder is; `assemble` needs no
secret.

The driver asks for the policy with `rootSetId(host.roots)`, which names
the application's set of root keys (EC-PQAI section 13.4). A service that
serves more than one set answers with the policy of that set, and with
status 426 when the set is retired: the application must then be updated.
Asked without a set, it answers with its first one.

`tools/ceremony.mjs` does the same from the command line, with no network:
it makes root keys and the log key, shows their public keys, and encodes,
signs, assembles and verifies a policy. Secret files are created readable
by their owner only and are never overwritten.

```sh
node tools/ceremony.mjs root-new root.seed
node tools/ceremony.mjs log-continue old-ed25519.seed log.seed   # a log witnesses already know
node tools/ceremony.mjs policy-encode policy.json policy.bin
node tools/ceremony.mjs policy-sign root.seed policy.bin signature-0
node tools/ceremony.mjs policy-assemble policy.bin policy.signed 0=signature-0 2=signature-2 4=signature-4
node tools/ceremony.mjs policy-verify policy.signed roots.json
node tools/ceremony.mjs root-set roots.json                       # what the service lists the set as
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

### Live receive limits

Keep the application ceiling in `receiveBudget`. On a service supporting the
authenticated `queue/limits` operation, set `useServiceReceiveLimits: true` and
`windowMs: 60000`. One request before each serialized pump returns the per-device
and per-account packet limits for one minute. The driver applies the smaller
value in each dimension to its own work units, including retries. A reduction
preserves charges already in the rolling window. A later increase never exceeds
the application ceiling. A missing or invalid response stops the pump before
queue work. Retry with backoff. Leave the option unset on older services.
The service independently enforces its packet counts at insertion time.
