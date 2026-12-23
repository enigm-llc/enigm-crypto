# EC-PQAI version 1

Draft 2, December 2026

## Status

This is a working draft. It has a first implementation and symbolic models
of its main parts (section 17). It has not been reviewed by an independent
party, it has not been measured on phones, and every part of it may change.
Section 18 lists the open issues. Nothing in this document should be read as
a claim about deployed software.

EC-PQAI is the protocol Enigm intends to use for messages and media. EC
stands for Enigm Crypto; PQAI names the two developments it is designed
for, quantum computers and cryptanalysis assisted by artificial
intelligence. The profile is built to stay useful when one of its algorithms
fails, whichever of the two causes it. It does that with standard
primitives, published constructions and a design in which every long-lived
secret depends on more than one hardness assumption.

## 1. Introduction

### 1.1 Goals

- Confidentiality and authenticity of messages and attachments between the
  devices of the participants, against the network and against the service
  that stores and forwards them.
- Protection against an adversary who records traffic today and breaks
  elliptic curves or one family of post-quantum algorithms later.
- Message history kept on the service, readable from any device of the
  account, without the service or any recovery secret being able to read it.
- Recovery after a temporary compromise of a device, for transport and for
  history, within a bounded interval and without the other side having to
  reply.
- Device lists controlled by the account's own devices, with public
  transparency for the parts that depend on the service.
- Replaceable algorithms: complete suites, authenticated identifiers and a
  signed policy that can retire a suite quickly.

### 1.2 Non-goals

- Hiding who talks to whom, when, or how much, from the service or the
  network.
- Protecting content on a device that an adversary controls.
- Forward secrecy for messages that the user keeps in server-side history.
- Account credentials, the private vault, contact discovery and the media
  path of calls. They are separate systems.
- Recovering messages when every device of an account is lost. There is no
  recovery secret for messages.

### 1.3 Design principles

1. Only standardised primitives, combined with published constructions.
2. Where a secret is born, combine three key-establishment algorithms from
   different foundations. Where a secret is refreshed, chain it from the
   previous one.
3. One public-key construction (session setup and its smaller sibling, the
   epoch step), one authenticated cipher, one key derivation function.
4. Key updates are driven by the sender and need nothing from the receiver
   except a published key.
5. History is a separate layer with its own key. It never reuses transport
   keys.
6. Devices, not the service, decide which devices belong to an account.
7. Complete, predefined suites. No negotiation of individual algorithms.
8. Every failure is a rejection. Nothing falls back to a weaker mode.

### 1.4 Relation to existing work

The symmetric part of a session is the chain of the Double Ratchet. The
asymmetric part replaces its interleaved Diffie-Hellman ratchet with epochs
started by the sender, each a fresh encapsulation to a key the receiver
publishes, mixed into a root that chains from the previous one. This is the
pattern of the MLS key schedule (RFC 9420), reduced to two parties and one
direction. Periodic post-quantum rekeying has the same purpose as in Apple's
PQ3 and Signal's Sparse Post-Quantum Ratchet; here it is driven by the sender
alone. Device lists follow the signature chains popularised by
Keybase. Transparency uses RFC 6962 trees with C2SP checkpoints and
witnesses.

## 2. Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in
RFC 2119 and RFC 8174.

- Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`.
- `opaque x[n]` is exactly n bytes. `opaque x<>` is a `u32` length followed
  by that many bytes.
- `T x<a..b>` is a `u8` count between a and b followed by that many values
  of type T. Lists of suites are in strictly increasing order, so that a
  set has one encoding.
- `frame(a, b, ...)` is the concatenation of each argument preceded by its
  length as a `u32`.
- `H(x)` is SHA-512. `H32(x)` and `H16(x)` are its first 32 and 16 bytes.
- `HMAC(k, m)` is HMAC-SHA-512.
- `KDF(salt, ikm, info, n)` is HKDF-SHA-512: `HKDF-Expand(HKDF-Extract(salt,
  ikm), info, n)`.
- `Seal(k, nonce, aad, m)` and `Open(k, nonce, aad, c)` are AES-256-GCM with
  a 96-bit nonce and a 128-bit tag.
- `L("purpose")` is the ASCII string `EC-PQAI v1 purpose`. Every hash and
  key derivation in this document starts with such a label.
- Times are `u64` milliseconds since the Unix epoch, UTC. A clock tolerance
  of five minutes applies wherever a time is checked.
- Structures are encoded field by field in the order shown, with no padding
  and no optional fields other than those stated. Decoders MUST reject
  trailing bytes, unknown versions and lengths outside the stated bounds.
- Comparisons of secrets and authentication tags MUST be constant-time.

## 3. Suite EC-PQAI-1

Suite identifier `0x0001`.

| Purpose | Algorithm | Reference |
| --- | --- | --- |
| Classical key agreement | X25519 | RFC 7748 |
| Post-quantum key encapsulation | ML-KEM-1024 | FIPS 203 |
| Second post-quantum key encapsulation, session setup only | FrodoKEM-1344, AES matrix generation, standard (salted) form | ISO/IEC 18033-2:2006/Amd 2:2026 |
| Classical signature | Ed25519 | RFC 8032 |
| Post-quantum signature | ML-DSA-87 | FIPS 204 |
| Hash-based signature, root keys only | SLH-DSA-SHA2-256s | FIPS 205 |
| Authenticated encryption | AES-256-GCM | FIPS 197, SP 800-38D |
| Hash, MAC, key derivation | SHA-512, HMAC, HKDF | FIPS 180-4, RFC 2104, RFC 5869 |

ML-KEM and ML-DSA rest on structured lattices, FrodoKEM on unstructured
lattices, SLH-DSA on hash functions only. A second suite that adds a
code-based mechanism is planned once its standard is final; see section 13.

### 3.1 Hybrid signatures

A device identity key is an Ed25519 key pair and an ML-DSA-87 key pair.

```
HybridSign(key, purpose, m):
    t  = frame(L("signature"), u16(suite), purpose, H(m))
    s1 = Ed25519.Sign(key.ed25519, t)
    s2 = ML-DSA-87.Sign(key.mldsa, t, ctx = "EC-PQAI v1")
    return s1 || s2                      # 64 + 4627 bytes
```

Verification succeeds only if both signatures verify. `purpose` is one of the
ASCII strings named in this document and separates every use of a key.

Ed25519 verification is strict: non-canonical encodings of the public key or
of R, scalars S not below the group order, and public keys or R of small
order are rejected, and the cofactorless equation is used. ML-DSA signing is
the hedged variant of FIPS 204.

A root key (section 13) adds an SLH-DSA-SHA2-256s key pair and a third
signature over the same `t`, with the same context string as ML-DSA. All
three must verify.

### 3.2 Key establishment components

- X25519: the shared secret MUST be rejected if it is all zero.
- ML-KEM-1024: encapsulation keys and ciphertexts are checked as required by
  FIPS 203 sections 7.2 and 7.3.
- FrodoKEM-1344: the standard form with a salt is used, never the ephemeral
  form, because the public key is used by many senders.

Secrets from these components are never used directly. They are framed
together and passed through `KDF` with a transcript that contains every
public key and ciphertext involved (sections 7.2 and 7.4). The derived key is
secret if at least one component is secure, under the usual assumption on
HKDF as a combiner; proving this for the exact construction is part of the
formal work.

### 3.3 Authenticated encryption

AES-256-GCM is used with nonces of 12 random bytes, also where the key is
used once. If a device is restored to an older state and derives the same
key again, random nonces keep that harmless; counters would not. The only
exception is the attachment stream (section 9), whose key comes from a fresh
random file key and is never derived twice.

AES-GCM does not commit to its key. Wherever one ciphertext is opened by
several parties with a key they receive separately, a commitment derived from
the key is stored next to the ciphertext and checked before decryption
(sections 8.2 and 9).

### 3.4 Padding

Plaintexts are padded before encryption so that lengths fall into buckets.

```
Padme(n):                     # n >= 64
    e = floor(log2(n)); s = floor(log2(e)) + 1
    mask = (1 << (e - s)) - 1
    return (n + mask) & ~mask
```

A padded plaintext is `u32(len) || data || zeros`, of total length
`max(64, Padme(4 + len))`. The overhead never exceeds 12 per cent.

### 3.5 Randomness

All random values come from the operating system generator, mixed with a
device secret as described in RFC 8937, so that a weak generator alone does
not expose keys.

## 4. Entities and identifiers

An **account** belongs to one user. A **device** is one installation of the
application on one phone or computer. A **conversation** has two or more
accounts. The **service** stores and forwards data; it is not trusted for
confidentiality or authenticity.

| Identifier | Size | Properties |
| --- | --- | --- |
| `account_id` | 16 to 64 bytes | Assigned at creation, never reused, at least 128 bits of entropy |
| `device_id` | 16 bytes | Random, chosen by the device |
| `conversation_id` | 16 to 64 bytes | Assigned at creation |
| `message_id` | 16 bytes | Random, chosen by the sending device |
| `file_id` | 16 bytes | Random, chosen by the sending device |

How a human-readable name maps to an `account_id` is a service function and
is outside this protocol. Users confirm it with the verification code of
section 6.5.

## 5. Device keys

Each device generates its keys locally. Private keys are stored as the seeds
or randomness from which the standards derive them.

### 5.1 Identity key

```
struct {
    opaque ed25519[32];
    opaque mldsa[2592];
} IdentityKey;

identity_key_id = H32(frame(L("identity"), u16(suite), ed25519, mldsa))
```

The identity key signs. It is never used for key agreement.

### 5.2 Receive key

A short-lived key that senders use to refresh their sessions (section 7.4).

```
struct {
    u16    suite;
    opaque account_id<>;
    opaque device_id[16];
    u32    serial;                 # increases with every key the device publishes
    u64    not_before;
    u64    not_after;              # at most 14 days after not_before
    opaque x25519[32];
    opaque mlkem[1568];
} ReceiveKey;

receive_key_id = H32(frame(L("receive key"), encode(ReceiveKey)))
signature      = HybridSign(identity, "receive key", encode(ReceiveKey))
```

A device publishes a new receive key every 7 days. It deletes the private
part of an old one once `not_after` has passed and it has since emptied its
packet queue (section 8.5).

### 5.3 Setup key

A longer-lived key used to create sessions (section 7.2). It is the only key
that carries a FrodoKEM public key.

```
struct {
    u16    suite;
    opaque account_id<>;
    opaque device_id[16];
    u32    serial;
    u64    not_before;
    u64    not_after;              # at most 90 days after not_before
    opaque x25519[32];
    opaque mlkem[1568];
    opaque frodo[21520];
} SetupKey;

setup_key_id = H32(frame(L("setup key"), encode(SetupKey)))
signature    = HybridSign(identity, "setup key", encode(SetupKey))
```

A device publishes a new setup key every 30 days and deletes old private
parts under the same rule as receive keys.

### 5.4 Accepting published keys

A sender accepts a receive key or setup key only if:

- the signature verifies under the identity key of a device that is active in
  the account's device list (section 6), and the key names that account and
  that device;
- the current time lies between `not_before` and `not_after`;
- `serial` is not lower than the highest serial it has accepted for that
  device and key type.

There are no one-time keys. Their purpose, forward secrecy of the first
messages and protection against replay, is met by short receive-key lifetimes
and by the replay record of section 7.3, without a pool of keys to exhaust
or to track.

## 6. Device lists

### 6.1 Entries

The devices of an account are recorded in an append-only chain of signed
entries. A chain is an **era**. An account starts in era 0 and moves to a
new era only when it starts from zero (section 11.4).

```
struct {
    u8     version;                # 1
    opaque account_id<>;
    u32    era;
    u32    seq;
    opaque previous[64];           # entry hash of seq - 1, zero for seq 0
    opaque previous_era_head[64];  # last entry hash of the previous era,
                                   # zero unless seq is 0 and era is not 0
    u8     action;                 # 1 add, 2 remove, 3 update
    opaque device_id[16];          # the device the entry is about
    opaque signer[16];             # the device that signs the entry
    u64    time;
    select (action) {
        case add:
            IdentityKey identity;
            u16    suites<1..8>;
        case update:
            u16    suites<1..8>;
        case remove:
            ;
    };
} DeviceListEntry;

signature  = HybridSign(signer identity, "device list entry", encode(entry))
entry_hash = H(frame(L("device list entry"), encode(entry), signature))
```

An entry does not carry a signature by the device it adds. That device
proves it holds its identity key by publishing keys signed with it that
name the account and the device (section 5.4); without them nobody sends to
it.

### 6.2 Validity

Replaying an era from `seq` 0 gives the set of active devices. An entry is
valid if all of the following hold.

- `seq` and `previous` continue the chain; `account_id` and `era` match.
- `seq` 0 is an `add` whose signer is the device it adds.
- Otherwise the signer is active before the entry is applied.
- `add`: the device is not active and the active set does not exceed 5
  devices afterwards.
- `update`: the signer is the device itself.
- `remove`: the device is active. Any active device may remove any device,
  including itself.
- The signature of the entry verifies.

A device that has been removed cannot be added again; a reinstalled device
joins with a new `device_id` and a new identity key. An identity key that
is in the list cannot be added under another `device_id`. Only a device
itself signs its `update` entry.

### 6.3 Using a device list

A sender encrypts to every active device of every account in the
conversation, taken from device lists it has verified. It keeps, for each
account, the era, the highest `seq` and the entry hash it has accepted, and
never accepts a list that does not extend what it has.

New `add` entries of another account are used only after the transparency
checks of section 12. `remove` entries take effect as soon as they verify.
A new era of a contact replaces the old one only through the procedure of
section 11.4 and is shown to the user as a change of keys.

### 6.4 Consistency between peers

Devices that talk to each other tell each other which device lists they see.
Section 7.6 defines a state section carried in packets; section 12.5 defines
how it is checked. A list shown to a contact but not to the account's own
devices is detected as soon as that contact sends a packet.

### 6.5 Verification code

Two users can compare a code derived from the first entry of each account's
current era:

```
g_a, g_b = entry hashes of seq 0 of each account, ordered bytewise
code = sixty decimal digits from H(frame(L("verification code"), g_a, g_b))
```

The digits are taken twelve times as five digits from successive five-byte
groups, each reduced modulo 100000. A match confirms both device lists from
their origin. Devices added later inherit the confirmation through the
chain. A new era changes the code.

A device may also show the comparison as a code to scan: its own account,
era and first entry hash, followed by the account, era and first entry hash
it holds for the other user. The scanning device accepts it only if both
match what it holds itself. A code that does not match means the two
devices were shown different lists and is treated as in section 12.5.

Whether a contact has been verified is recorded on the device, together
with the era and first entry hash it was verified against, and holds only
while the contact's list still starts with that entry. It is not stored by
the service.

A device sends its marks to the other devices of its account as a control
payload on the sessions between them, when a mark changes and when a device
is added. A device accepts such marks only from devices that are active in
its own account. A user therefore verifies a contact once: the mark follows
the user to every device, and is lost only when the contact starts from
zero.

## 7. Sessions

### 7.1 Overview

A session carries keys from one device to one other device, in one
direction. Two devices that both send have two sessions. A session is shared
by every conversation in which the first device sends to the second.

A session is created by a **setup**, which combines X25519, ML-KEM-1024 and
FrodoKEM-1344 and is signed by the sender. It then runs through **epochs**.
Within an epoch, keys advance by a one-way chain, one key per packet. A new
epoch is started by the sender alone, with a **step**: a fresh X25519 and
ML-KEM-1024 encapsulation to the receiver's current receive key, mixed into
the root of the previous epoch.

```
setup  ->  root  ->  R0, CK0  ->  MK(0,0), MK(0,1), ...
                     |  step
                     v
                     R1, CK1  ->  MK(1,0), MK(1,1), ...
```

An adversary who can break every step but never held device state still
needs the root, which is protected by all three setup components. An
adversary who copied the state of an epoch loses the session at the next
step, provided it does not also hold the private part of the receive key
used.

### 7.2 Setup

The sender holds the receiver's verified device list entry, a valid setup
key and, if one is valid, a receive key. X25519 and ML-KEM use the receive
key when there is one and the setup key otherwise. FrodoKEM always uses the
setup key.

```
struct {
    u8     version;                # 1
    u16    suite;
    opaque setup_key_id[32];
    opaque receive_key_id[32];     # zero if the setup key's own keys are used
    opaque ephemeral[32];          # X25519 public key
    opaque mlkem_ct[1568];
    opaque frodo_ct[21696];
    u64    created;
    u8     flags;                  # bit 0: a pre-shared key is mixed in
    opaque nonce[12];
} SetupHeader;

struct {
    opaque sender_account_id<>;
    opaque sender_device_id[16];
    u32    sender_era;     u32 sender_seq;     opaque sender_head[32];
    u32    recipient_era;  u32 recipient_seq;  opaque recipient_head[32];
} SetupClaims;
```

`sender_head` and `recipient_head` are the first 32 bytes of the entry hash
at the given `seq`, as the sender sees the two device lists.

```
th    = H(frame(L("setup"), encode(SetupHeader),
                recipient_account_id, recipient_device_id,
                recipient_identity_key_id))
ss_x  = X25519(ephemeral private, receiver x25519)
ss_m  = ML-KEM-1024 shared secret of mlkem_ct
ss_f  = FrodoKEM-1344 shared secret of frodo_ct
prk   = HKDF-Extract(salt = th, ikm = frame(ss_x, ss_m, ss_f, psk))
k     = HKDF-Expand(prk, frame(L("setup seal")), 32)

sig    = HybridSign(sender identity, "setup",
                    frame(th, encode(SetupClaims)))
sealed = Seal(k, nonce, th, encode(SetupClaims) || sig)

sid    = H16(frame(L("session"), th))
root   = HKDF-Expand(prk, frame(L("session root"),
                                H(encode(SetupClaims))), 32)
```

`psk` is empty unless a pre-shared key is used (section 11.1). The setup
header and `sealed` travel in the first packets of the session
(section 7.6). The sender's identity is inside `sealed`: the service sees
which device the setup is for, not a signature it could show to others.

The session identifier and both identities are bound into the root, so two
parties that disagree about who is talking derive different keys.

### 7.3 Accepting a setup

The receiver:

1. checks version and suite, and that policy allows the suite (section 13);
2. finds the private keys named by `setup_key_id` and `receive_key_id`;
3. checks that `created` is not in the future and falls inside the validity
   of the keys used;
4. computes `th`, the three secrets, `prk` and `k`, and opens `sealed`;
5. finds the sender's device in the sender's device list, at or after
   `sender_seq`, and verifies `sig` under its identity key;
6. checks `recipient_*` against its own device list (section 12.5);
7. rejects the setup if it has already accepted one with the same `th`;
8. records `th`, creates the receiving session and binds it to the sender's
   account, device and identity key.

The record of accepted `th` values is kept while the private keys they used
exist. A setup that fails any check is discarded without changing state.

A setup is processed before its sender is known, and costs the receiver
three decapsulations. The checks of steps 1 to 3 need no private key and
come first. The service limits the setups it accepts per sending device and
receiver. A receiver processes at most 20 setups an hour from unverified
senders and keeps the rest waiting. Other devices of the receiver's account
share a separate window of 20 setups an hour only when the current local
list confirms both devices as active. The account identifier alone grants
no extra capacity. Both windows persist across restarts. Every setup still
requires sender authentication.
This applies to messages, deletions, detached packets and retries. Linking with
a secret code is a separate operation. A caller hint cannot grant an exemption.
A device whose setup opens but fails step 5 or 6 is ignored for an hour.

### 7.4 Epochs and steps

```
Epoch(R, secret, e, t):
    out = KDF(salt = R, ikm = secret,
              info = frame(L("epoch"), sid, u32(e), t), 64)
    return out[0:32], out[32:64]          # R_e, CK_e
```

Epoch 0 is `Epoch(root, "", 0, th)`. The root is erased afterwards.

A step moves the session from epoch e - 1 to epoch e.

```
struct {
    u8     kind;                   # 1 standard, 2 deep
    opaque receive_key_id[32];
    opaque ephemeral[32];
    opaque mlkem_ct[1568];
    select (kind) {
        case deep:
            opaque setup_key_id[32];
            opaque frodo_ct[21696];
    };
} Step;

t      = H(frame(L("step"), sid, u32(e), encode(Step)))
secret = frame(ss_x, ss_m)             # standard
secret = frame(ss_x, ss_m, ss_f)       # deep
R_e, CK_e = Epoch(R_(e-1), secret, e, t)
```

`R_(e-1)` and every key of epoch e - 1 that the sender still holds are
erased. A deep step adds a FrodoKEM encapsulation to the receiver's setup
key. It is used when policy asks for it (section 13.3).

A step is due on a session when the sender holds a valid receive key of the
receiver and one of these is true:

- the epoch has carried as many packets as its threshold, a number drawn
  uniformly between 45 and 55 when the epoch began;
- the epoch began 7 or more days ago;
- the receive key differs from the one used for the current epoch.

Before sending a message, the sender takes the steps that are due on the
sessions it is about to use, at most 16 for one outgoing message. The oldest
epochs go first and the rest wait for later messages. On an unmetered connection, a
device SHOULD send packets that carry no message (section 7.6) in order to
take steps that have been due for more than 7 days, on sessions it has used
in the last 30 days.

If the receiver has no valid receive key, the session continues in its
current epoch. Nothing fails; the session simply does not refresh until the
receiver publishes a key again.

A sender MUST NOT start epoch e + 1 before the service has accepted, for
that receiver, a packet of epoch e that carries the step (or the setup, for
epoch 0).

### 7.5 Message keys

```
MK(e, n)   = HMAC(CK(e, n), 0x01)[0:32]
CK(e, n+1) = HMAC(CK(e, n), 0x02)[0:32]
```

Each packet uses the next message key. The sender erases `CK(e, n)` and the
message key as soon as the packet is built. All changes that a message
causes in the sender's sessions MUST be written to storage before any packet
of that message leaves the device.

### 7.6 Packets

```
struct {
    u8     version_flags;          # high four bits: version, 1
                                   # low four bits: bit 0 setup, bit 1 step,
                                   # bit 2 state, bit 3 not attached to a
                                   # message
    opaque sid[8];                 # first 8 bytes of the session identifier
    u32    epoch;
    u32    n;                      # index of this packet in its epoch
    select (setup) { SetupHeader setup; opaque sealed<>; };
    select (step)  { u32 pn; Step step; };
    select (state) { State state; };
    opaque nonce[12];
    opaque body[];                 # to the end of the packet
} Packet;

struct {
    u32    sender_era;     u32 sender_seq;     opaque sender_head[16];
    u32    recipient_era;  u32 recipient_seq;  opaque recipient_head[16];
    opaque sender_receive_key[8];  # first bytes of the sender's current
                                   # receive_key_id
} State;

aad  = frame(L("packet"), H(bytes of the packet before nonce), binding)
body = Seal(MK(epoch, n), nonce, aad, payload)

struct {
    u8     type;                   # 0 none, 1 content key, 2 history key,
                                   # 3 control
    opaque data[];                 # to the end of the plaintext
} Payload;
```

`pn` is the number of packets sent in the previous epoch. The receiver finds
the session from the sending device and the 8 bytes of `sid`.

For a content key, `data` is `u8 retention || K` (section 8.2).

`binding` is the content hash of the message (section 8.2) for a packet that
belongs to a message, and `frame(L("detached"), recipient_device_id)`
otherwise.

- The setup is attached to packets of epoch 0 until the service has accepted
  one of them. A packet with a setup has `epoch` 0.
- A step is attached to packets of its epoch until the service has accepted
  one of them.
- The state section is attached to every packet that carries a step, and to
  the first packet after the sender's view of either device list changed or
  after it published a new receive key.

A packet that carries a content key and nothing else is 79 bytes. A step
adds 1,637 bytes, a state section 56, a deep step 23,365 and a setup about
28,200.

### 7.7 Receiving

For a packet on a known session, with current epoch E and next index N:

1. If a stored key exists for (`epoch`, `n`), use it.
2. If `epoch` = E and `n` >= N, derive the keys from N to `n`, store those
   before `n`, and use the one at `n`.
3. If `epoch` = E + 1 and the packet carries the step, store the remaining
   keys of epoch E up to `pn`, process the step with the private keys it
   names, derive the new epoch, then continue as in 2.
4. If `epoch` = E + 1 without the step, or `epoch` > E + 1, keep the packet
   and try again after later packets have been processed.
5. Anything else is rejected.

State is changed only after the body has been opened successfully. The
payload type MUST match the kind of packet. For a content key, the receiver
also checks the message as described in section 8.3.

Limits: at most 1,000 stored keys per session, each kept at most 30 days; a
packet that would need more is rejected. At most 64 packets kept waiting per
session, each at most 7 days.

A packet for an unknown session without a setup is kept under the same limit;
the setup may arrive later.

### 7.8 Replacing a session

A device may create a new session to a peer at any time. It then stops using
the old one. The receiver keeps the old receiving session for 7 days after
it accepts the new setup, and keeps at most 4 receiving sessions per sender
device.

A receiver that cannot process a session (waiting limits exceeded, a private
key no longer held) sends the sender a control payload asking for a new
session, at most once an hour per peer:

```
Control { u8 code = 1; opaque sid[16]; }     # please replace this session
```

Content it could not decrypt is recovered from history if another device of
the account received it (section 10).

A session belongs to one suite. Moving to another suite means a new setup.

A receiver MUST reject packets from a device once it has applied the entry
that removes that device from its account.

### 7.9 Preparing sessions

A device may create a session before it has anything to send, with a packet
that carries the setup and no payload. Clients SHOULD do so:

- when a conversation is created, or its membership or a member's device
  list changes, towards the devices concerned;
- when they accept a setup from a device, towards that device, so that a
  reply is immediate;
- in the background, for the conversations the user writes in.

Preparation MUST NOT be triggered by the user opening a conversation or
typing in it. The service does not learn those things and must not learn
them through key requests. Published keys of contacts are refreshed on a
schedule that does not depend on what the user looks at.

## 8. Messages

### 8.1 Recipients

The recipients of a message are all active devices of all accounts in the
conversation, including the sender's other devices, at most 504. The limit
follows from 100 members with 5 devices each.

Which accounts are in a conversation MUST be established end to end: a
device adds an account to the recipients of a conversation only on the
authority of a membership change authenticated by an administrator of that
conversation, never on the word of the service alone. Section 8.7 specifies
how.

The service MAY refuse a message that omits a device it considers active and
return the identifiers it expected. The sender then refreshes its device
lists and includes only devices that verify.

### 8.2 Message object

One object is stored per message and shared by all recipients.

```
struct {
    u8     version;                # 1
    u16    suite;
    opaque conversation_id<>;
    opaque message_id[16];
    opaque sender_account_id<>;
    opaque sender_device_id[16];
    u8     retention;              # 0 kept in history, 1 not kept
    opaque nonce[12];
} MessageHeader;

K     = 32 random bytes                       # content key
hh    = H(frame(L("content header"), encode(MessageHeader)))
prk   = HKDF-Extract(salt = L("content key"), ikm = K)
k_enc = HKDF-Expand(prk, frame("enc", hh), 32)
com   = HKDF-Expand(prk, frame("commit", hh), 32)

ciphertext = Seal(k_enc, nonce, frame(L("content"), hh, com), padded)
content_hash = H(frame(L("content hash"), encode(MessageHeader), com,
                       ciphertext))

struct {
    u16    content_type;           # defined by the application
    u64    sent_at;
    opaque body<>;                 # at most 1 MiB
} Content;
```

`padded` is the padded encoding of `Content` (section 3.4). The object is
the header, `com` and the ciphertext.

Each recipient device receives one packet whose payload is the retention
flag and `K`, and whose associated data contains `content_hash`. That packet is authenticated by a
key only the sender's device and that recipient share, so it tells the
recipient that this exact object comes from that sender. No signature is
needed, and a member who knows `K` cannot make another member accept
different content as the sender's.

The time and order assigned by the service are not authenticated. Clients
show `sent_at`.

### 8.3 Processing a message

With each packet the service gives the conversation identifier, the message
identifier and the content hash of the message it belongs to. A recipient
can therefore work through its queue without downloading any content.

For each packet, the recipient:

1. checks that the sender bound to the session belongs to the conversation;
2. opens the packet with the content hash it was given (section 7.7);
3. records the message identifier and writes the capsule (section 10.2) and
   the new session state in one write; a message whose retention flag says
   it is not kept gets no capsule;
4. acknowledges the packet to the service together with the capsule.

When it fetches the object, to show the message, it:

5. computes `content_hash` and checks that it is the one the packet was
   opened with, and that the header names the same conversation, message,
   sender and retention;
6. recomputes `com` from `K` and compares it;
7. decrypts and removes the padding.

An object that fails these checks is not shown, and its capsule is deleted.
A message identifier already recorded is acknowledged again without being
processed twice.

### 8.4 Sending

The sender creates the object, takes the steps that are due, builds one
packet per recipient device, writes all session changes, and uploads the
object, the packets and its own account's capsule.

The packets of a message may be uploaded in more than one request. A sender
that has no session yet with some devices uploads the object at once with
the packets for the others, and adds the remaining packets as those sessions
are created, within 24 hours. It keeps the content key sealed until then.
A message is never held back by the creation of sessions.

If an upload is abandoned, the keys it used are simply never seen by the
recipients; later packets carry higher indices and the receivers store the
skipped keys until they expire.

### 8.5 What the service must do

The service is trusted for none of the security properties, but these
behaviours are needed for delivery and for the bounds stated in this
document. Messages may be stored by a party other than the one that runs
accounts and keys, for example an organisation's own installation; the
duties apply to whoever stores them.

- Keep one immutable object per message identifier.
- Accept further packets for a message from the device that sent it, for
  devices that have none yet.
- Give, with each packet, the conversation identifier, the message
  identifier and the content hash of its message.
- Keep, for each device, a queue of the packets addressed to it, in the
  order it accepted them, and deliver a packet to that device only.
- Keep a packet until its device acknowledges it or is removed from its
  account, then delete it.
- When a message is deleted before all its packets are acknowledged, keep
  its `content_hash` and deliver the remaining packets marked as deleted, so
  that receivers can still advance their sessions. A receiver opens such a
  packet, discards the key and stores no capsule.
- Tell the sender when it has accepted the packets for each device.
- Serve device lists, the latest setup key and receive key of each device,
  and pending registrations, to the accounts allowed to see them.
- Keep the membership chain of each conversation (section 8.7), append an
  entry only if it continues the last one it holds, so that two entries
  never share a `seq`, and serve the chain to the members.
- Send notifications that carry neither content nor keys.

### 8.6 Content that is not kept

A message with `retention` 1 has no capsule on any account. Each device
erases `K` after the content has been shown or has expired. The key of a
call is sent this way, so that no capsule ever holds a media key; the entry
that records the call in the conversation is a separate, ordinary message
without the key. Messages that
disappear after a time are kept in history until they expire; the service
then deletes the object and its capsules, and devices erase their copies.

Deleting a message for everyone deletes the object, every capsule and, as
above, the content of undelivered packets. A device that has already opened
a message, or a service that keeps data it was asked to delete, is outside
what the protocol can control.

### 8.7 Membership

The accounts of a conversation with more than two members, and which of
them administer it, are recorded in a chain of signed entries, as the
devices of an account are (section 6). A conversation between two accounts
has no chain: its two accounts are fixed when it is created, and a device
sends to no other account in it.

```
struct {
    u8     action;                 # 1 add, 2 remove, 3 role
    opaque account_id<>;
    u8     role;                   # 0 member, 1 administrator; 0 for remove
} Change;

struct {
    u8     version;                # 1
    u16    suite;
    opaque conversation_id<>;
    u32    seq;
    opaque previous[64];           # entry hash of seq - 1, zero for seq 0
    opaque signer_account_id<>;
    opaque signer_device_id[16];
    u32    signer_era;             # the signer's own device list, as the
    u32    signer_seq;             # signing device held it
    opaque signer_head[16];        # first bytes of its entry hash at that seq
    u64    time;
    Change changes<1..100>;
} MembershipEntry;

signature  = HybridSign(signer identity, "membership entry", encode(entry))
entry_hash = H(frame(L("membership entry"), encode(entry), signature))
```

Applying the entries from `seq` 0, and the changes of each entry in order,
gives the members and their roles. An entry is valid if all of the following
hold.

- `conversation_id` matches, `seq` and `previous` continue the chain, the
  suite is one the device reads, and `time` is not earlier than the time of
  the previous entry nor later than the device's clock and the tolerance of
  section 2.
- `seq` 0: every change is an `add`, and the first adds the signer's account
  as an administrator.
- Otherwise the signer's account is an administrator before the entry is
  applied, or the entry has one change, the removal of the signer's own
  account: a member may leave, but only an administrator changes anything
  else.
- `add`: the account is not a member. A conversation has at most 100
  members.
- `remove`: the account is a member.
- `role`: the account is a member and the change gives it another role.
- After the entry at least one administrator remains, unless no member
  remains.
- The signing device is active in the signer account's device list at
  `signer_seq` of `signer_era`, as the verifying device holds that list
  with the checks of section 12.4; `signer_head` matches that list; and the
  signature verifies under that device's identity key. A device that holds
  an earlier position of that list fetches the rest first.

A device that has been removed from its account, or that belongs to an
earlier era of it, signs no further entry, and its identity key is no longer
held by verifiers. An entry it signed while it was active is accepted only
if a later entry of the same chain verifies under an active device of an
account that administers the conversation in the last state the verifying
device reached through verified entries alone: the state it held, or the
state after the last entry it verified before the unverifiable ones. That
signer accepted the earlier entry when it was made, and its signature covers
it through `previous`. The changes of the entries being covered never decide
who covers them, so an unverifiable entry cannot name its own coverer. When
the first entry of the chain is itself unverifiable, there is no such state,
and only an active device of the founding account covers it. The last entry
of a chain is therefore always verified in full, and an adversary who holds
the key of a removed device, or a service that forges entries in its name,
cannot extend a chain.

A device keeps, for each conversation that has a chain, the members, their
roles, the accounts that were members, and the entry hash of every `seq`. It
accepts entries only in order. An entry at a `seq` it already holds is
compared; a different one is a fork, and the device stops sending to that
conversation and warns the user. A rejected entry changes nothing.

A device adds an account to the recipients of a conversation that has a
chain only if its chain makes that account a member, and sends only while
its own account is one. The service's list may be narrower, for instance
while a removal reaches every member; the device then sends to the accounts
in both. It never sends to an account outside the chain because the service
names it. When it processes a packet (section 8.3, step 1), the sender's
account must be a member or have been one.

Members tell each other which chain they hold. Inside the content of the
messages a device sends to such a conversation, it gives the `seq` of its
chain and the first 16 bytes of the entry hash at that `seq`. A receiver
that holds that `seq` compares the hash, and a mismatch is a fork as above;
a receiver that holds less fetches the missing entries. A chain shown to
some members but not to others is detected as soon as they write to each
other.

The chain shows the service which accounts administer a conversation and
when its membership changed. The service already knows the members (section
15.6); hiding them remains open (section 18, item 5). An entry with its
signature is about 4,850 bytes, plus the encoded changes.

## 9. Attachments

An attachment is encrypted under its own random 32-byte file key `FK`, in
chunks, without any text encoding.

```
struct {
    u8     version;                # 1
    u16    suite;
    opaque file_id[16];
    opaque salt[32];
    u32    chunk_size;             # 65536
} FileHeader;

fh       = H(frame(L("file header"), encode(FileHeader)))
prk      = HKDF-Extract(salt = salt, ikm = FK)
k_stream = HKDF-Expand(prk, frame(L("file stream"), fh), 32)
com      = HKDF-Expand(prk, frame(L("file commit"), fh), 32)

stream  = u64(length) || data || zeros     # total max(64, Padme(8 + length))
nonce_i = u8(last ? 1 : 0) || 0x000000 || u64(i)
chunk_i = Seal(k_stream, nonce_i, frame(L("file chunk"), fh, com),
               stream[i * 65536 .. (i + 1) * 65536])

list      = H32(chunk_0) || H32(chunk_1) || ...
file_hash = H(frame(L("file"), encode(FileHeader), com, list))
```

The stored object is the header, `com`, the chunks and `list`. Exactly one
chunk, the last, has the `last` flag; it may be shorter than the chunk size.

The message that announces the attachment carries, inside its encrypted
content, `file_id`, `FK`, `file_hash` and the padded size. A recipient
fetches `list`, checks it against `file_hash`, and checks each chunk against
`list` before decrypting it. This makes the attachment as authentic as the
message, lets large media be played while it downloads, and stops a member
who knows `FK` from replacing the stored file.

Forwarding an attachment means encrypting it again under a new file key and
a new `file_id`.

## 10. History

### 10.1 History key

Each account has a history key `HK_h`, 32 random bytes, numbered by a
history epoch h that starts at 1. It exists only on the account's devices.
It protects messages and attachments and nothing else: contacts, profile and
anything that must survive starting from zero are kept elsewhere.

### 10.2 Capsules

A capsule lets any device of the account recover the content key of one
message.

```
ctx = frame(L("capsule"), account_id, u32(h), conversation_id, message_id,
            sender_account_id, sender_device_id, content_hash)
wk  = KDF(salt = ctx, ikm = HK_h, info = "wrap", 32)

struct {
    u32    history_epoch;          # h
    opaque nonce[12];
    opaque wrapped[48];            # Seal(wk, nonce, ctx, K)
} Capsule;                         # 64 bytes
```

The sender in `ctx` is the one bound to the session the packet arrived on.
A device that reads history rebuilds `ctx` from the header of the object, so
a capsule opens only next to the object, the conversation and the sender
that the device which made it had verified.

- The receiving device creates the capsule and writes it to its own storage
  in the same write that advances the session. It acknowledges the packet
  only together with the capsule.
- The sending device uploads the capsule of its own account with the
  message.
- The service keeps the first capsule it receives for an account and
  message. A device that is told a capsule already exists SHOULD check that
  it opens to the same key and replace it if it does not.
- A device uses the newest history epoch. If the service reports an epoch
  the device does not hold yet, the device keeps the content key locally and
  uploads the capsule, and the acknowledgement, once it has the key.

To read history, a device fetches objects and capsules, opens each capsule
with the history key of its epoch, and decrypts the object.

### 10.3 Rotation

The history key is replaced every 7 days, whenever a device is removed, and
when the user asks for it. Any active device may do it.

```
check(HK)  = H32(frame(L("history check"), account_id, HK))

link_h     = nonce || Seal(lk, nonce, ctx, HK_h)
    ctx = frame(L("history link"), account_id, u32(h))
    lk  = KDF(salt = ctx, ikm = HK_(h+1), info = "link", 32)

transfer   = u8(1) || u32(h + 1) || nonce || Seal(tk, nonce, ctx, HK_(h+1))
    ctx = frame(L("history next"), account_id, u32(h + 1))
    tk  = KDF(salt = ctx, ikm = HK_h, info = "next", 32)
```

1. The device draws `HK_(h+1)` and sends `transfer`, as a history key
   payload on its sessions, to every other active device of the account.
2. It asks the service to move the account from h to h + 1, giving
   `check(HK_(h+1))` and `link_h`. The service does this once; a second
   request for the same h fails.
3. A device that sees the account at h + 1 starts using the key it holds if
   its check matches. A device that holds a matching key and sees no change
   after an hour may make the request of step 2 itself.

The new key reaches the other devices under two protections at once: the
sessions between them, and a key derived from the previous history key. An
adversary needs both a device's session state and the previous history key
to follow a rotation, and public-key cryptography alone gives neither.

`link_h` lets the holder of a history key open every earlier one, so a new
device needs only the current key. A removed device keeps the keys it had
and receives no new one.

### 10.4 A new device

A device that joins an account receives the current history key from the
device that admits it (section 11.1):

```
transfer = u8(2) || u32(h) || HK_h
```

This form is accepted only on a session whose setup mixed in the pre-shared
key of the linking procedure and whose sender signed the receiver's device
list entry. The new device fetches the links and derives the earlier keys.

### 10.5 Erasure

Starting from zero (section 11.4), the reverse PIN and removing a device
destroy every history key on the device concerned. When no device of the
account holds a history key any more, stored history cannot be read by
anyone, including from copies the service or its providers may retain.

## 11. Devices and accounts

### 11.1 Adding a device

The new device N must first authenticate to the account with the user's
credentials. It generates its identity, setup and receive keys and registers
them with the service as pending. It then shows a code to be scanned:

```
struct {
    u8     version;                # 1
    opaque account_id<>;
    opaque device_id[16];
    opaque identity_key_id[32];
    opaque secret[32];             # random, never sent to the service
    u64    expires;                # at most 10 minutes ahead
} LinkCode;
```

On a device E that is already active, the user opens the linking screen,
confirms with the device's PIN or biometrics, and scans the code. Then:

1. E fetches N's pending registration and checks that the account matches,
   that the identity key has the scanned identifier, and that the published
   keys verify under it and name this account and device.
2. E creates a session to N with `psk = secret` and sends a control payload
   `{ code = 2 }`, the offer. N creates a session to E, also with
   `psk = secret`, and answers `{ code = 3; opaque th_offer[64] }`, the
   accept, naming the `th` of E's setup.
3. E checks N's answer: its setup opens with `secret` and is signed by the
   identity key whose identifier was in the code.
4. E appends the `add` entry for N to the device list and sends N the
   history key (section 10.4). Every device of the account is notified.

N accepts at most one offer per code. It trusts the device list it is given
because the offer could only come from someone who saw the code. E adds the
right key because the code, scanned from N's own screen, names it.

Both properties rest on the code being seen only by the device that scans
it while it is valid. Devices MAY also show six digits for the user to
compare: the first eight bytes of
`H(frame(L("link code"), th_offer, th_accept))`, read as an integer and
reduced modulo 1,000,000. They tie the two setups together and protect a
user whose code was seen by someone else.

Contacts see that a device was added.

### 11.2 Removing a device

Only a device of the account can sign a removal: any active device appends
a `remove` entry. A removal asked for elsewhere, such as the account's web
console, takes effect for the user at once: the service stops serving the
device and no longer shows it. The entry itself is appended, without asking
the user again, by the next device of the account that connects. Until then
senders may still encrypt to the removed device; nothing is delivered to it.
If the account has no device left, the entry is never needed: the next
device starts from zero.

The removing device deletes its sessions with the removed one and rotates
the history key. Other devices and
contacts stop sending to the removed device when they apply the entry.

Logging out does not remove a device: its keys stay sealed on it and it
remains a recipient. Removing the device, the reverse PIN and uninstalling
the application destroy its keys.

### 11.3 Reverse PIN

Entering the reverse PIN destroys the device's history keys and sessions. If
it was the account's only device, the history on the service can no longer
be read.

### 11.4 Emptying the account and starting from zero

These are two operations. Both erase everything of the account that is
protected end to end: messages, attachments, call records, its direct
conversations, and its membership of groups. Both keep the account itself,
contacts, profile, subscriptions and settings. They differ in what happens
to devices and keys.

**Emptying the account** keeps the devices and their keys. It is what a user
does to remove their communications, from a device, from the account's web
console, or through a contact they authorised to do it.

1. The service erases the account's objects, packets, capsules and history
   links, and confirms it. A request that does not come from a device of
   the account needs whatever the service requires for that action; it
   needs no device key, because it gives access to nothing.
2. A device of the account rotates the history key (section 10.3) without
   publishing a link to the previous one.
3. Every device erases the content keys and history keys it held from
   before, when it learns that the account was emptied.

The device list, the identities and the sessions do not change. Contacts
see nothing: there is no change of keys and verification (section 6.5)
stays as it was.

**Starting from zero** gives the account new keys. It is for an account
none of whose devices can be used any more: the user signs in on a device
that has no keys and cannot be linked from another.

1. The service erases the account's communications and confirms it.
2. A new era begins: the device generates a new identity and appends entry 0
   of era + 1, with `previous_era_head` set to the last entry of the old
   era. History starts again at epoch 1 with a new key.
3. The devices of the old era are no longer part of the account, and
   nothing they sign is accepted any more. Each erases its keys when it
   learns of the new era.

Starting from zero takes effect at once, whichever device asks for it: a
user who has lost every device must not be kept waiting. What protects the
account is what protects signing in to it, and what follows: every device of
the old era stops being part of it, and every contact sees the change.

The new era starts with nothing verified: the marks of section 6.5 are not
carried over, on the device or wherever else the user keeps them, and the
user verifies contacts again.

Contacts see a new era as a change of keys and lose the verified state of
section 6.5. A new era is not signed by the old one, so contacts cannot tell
by cryptography alone that the same person made it: that is what the change
of keys they are shown means, and what verifying again settles. Starting
from zero is final. There is no way back to the previous era.

## 12. Key transparency

Device lists are signed by devices, so the service cannot add a device to an
account. Transparency addresses what signatures cannot: showing different
lists to different parties, hiding recent entries, and presenting a false
first entry for an account that a sender has never seen.

### 12.1 Log

Every device list entry is recorded in an append-only log, an RFC 6962
Merkle tree over SHA-256.

```
account_tag = H32(frame(L("kt account"), account_id))
event       = H32(frame(L("kt event"), account_tag, u32(era), u32(seq),
                        entry_hash))
leaf        = frame(L("kt leaf"), event, map_root)
```

`map_root` is the root, after the event, of an authenticated map from
`account_tag` to

```
value = H32(frame(L("kt value"), u32(era), u32(seq), entry_hash,
                  genesis_hash))
```

The map is a binary search tree ordered by key:

```
node  = SHA-256(frame(L("kt node"), key, value, left, right))
empty = SHA-256(frame(L("kt empty")))
```

The log builds the tree as the treap of its keys: every node has a higher
priority than its children, where

```
priority = SHA-256(frame(L("kt priority"), key))
```

compared as a big-endian number, the lower key winning a tie. The shape
then depends only on the keys the map holds: whoever replays the log
computes the same roots, and an event changes the nodes of one path.
Clients do not depend on the shape; they check the ordering.

A membership proof gives the node's value and children and, for each
ancestor, its key, value, sibling hash and side; it is checked against the
ordering and has at most 256 steps.

The log contains only hashes. An `account_id` is unguessable, so a tag
reveals nothing to someone who does not already know the account.

### 12.2 Checkpoints

A checkpoint is a C2SP checkpoint: origin, tree size and root hash. It
carries:

- the log's Ed25519 note signature, which witnesses verify;
- a hybrid signature by the log key, `HybridSign(log key, "checkpoint",
  checkpoint body)`, which clients require;
- cosignatures from witnesses that follow the C2SP witness protocol, in
  ML-DSA-44 or Ed25519.

The hybrid signature is a signature line of the note whose key name is the
origin and whose key identifier is computed, as for any note key, with the
signature type `0xff || "EC-PQAI v1 checkpoint"` and the log's identity key.
Its value is the hybrid signature over the note text.

An Ed25519 cosignature is verified with the rule of section 3.1. RFC 8032,
which the C2SP documents refer to, allows either equation and says nothing
about points of small order; a signature made as it describes satisfies the
rule.

Checkpoints have no extension lines; a note with one is rejected, because
ML-DSA-44 cosignatures do not cover them. Signature lines of keys that the
policy does not name are ignored. A cosignature of a key the policy names
that does not verify makes the client reject the whole note.

The log key is certified by the root keys (section 13.4).

Checkpoints are issued at a fixed interval, at most one every two minutes,
not once per entry, so that the rate at which they are submitted to
witnesses is known in advance. An entry becomes provable at the next
checkpoint.

### 12.3 Proofs

A proof for an account consists of a checkpoint, the last leaf of the tree
with its inclusion proof, and the membership proof of the account's tag in
that leaf's `map_root`.

A client accepts it if the log signature verifies, a quorum of the witness
operators named in the policy (section 13.3) have cosigned within the last
24 hours, with cosignatures that verify as section 12.2 says, the checkpoint
is consistent with the last one the client accepted, and the map value
matches the device list it was given. Clients store the last checkpoint and
never accept a smaller tree or a different root for the same size.

### 12.4 When proofs are required

- Before the first use of an account's device list in an era.
- Before sending to a device added to another account's list.
- A device checks its own account at least once a day and after every change
  it makes. A value that is not its own list is reported to the user and
  stops the device from sending until it is resolved.

An unreachable log or witness delays new devices and new contacts; it does
not interrupt conversations between devices that already trust each other.

### 12.5 Checks between peers

When a packet carries a state section (section 7.6), or a setup carries
claims (section 7.2), the receiver compares them with what it holds.

- `recipient_*` is the sender's view of the receiver's own account. If its
  `seq` is one the receiver has, the hash MUST match the receiver's list.
  If it is higher, the receiver fetches the missing entries of its own
  account. A mismatch, or entries the service cannot produce, means someone
  is showing a different list for the receiver's account: the device warns
  the user and stops sending.
- `sender_*` is the sender's own list. If its `seq` is higher than what the
  receiver holds, the receiver fetches and verifies the missing entries
  before sending to that account again. A mismatch at a `seq` it holds is
  reported in the same way.
- `sender_receive_key` tells the receiver that the sender has a new receive
  key. If the directory does not serve a key with that identifier, the
  service is withholding it.

These checks are authenticated by session keys, not by signatures. They keep
working between devices that already share sessions even if every signature
algorithm of the suite fails.

## 13. Suites and policy

### 13.1 Suites

A suite fixes every algorithm and parameter. Its identifier is part of every
signed or derived transcript. There is no negotiation of single algorithms
and no message that proposes a choice.

A device lists the suites it supports in its device list entry. A sender
uses the highest suite that it and the receiver both support and that policy
allows for writing. Because the list is signed by the account's devices, the
service cannot remove a suite from it.

Each client has a floor compiled in: the set of suites it will ever write
with. Nothing received over the network can extend that set.

| Suite | Use |
| --- | --- |
| `0x0001` EC-PQAI-1 | Section 3 |
| `0x0002` | Reserved for a suite that adds a code-based mechanism to session setup once its standard is final |
| `0xFF00` to `0xFFFF` | Laboratory suites. Never accepted outside test builds |

### 13.2 Reading and writing

A suite may be allowed for reading only. Data protected under it can still
be opened, no new session is created with it, and existing sessions under it
are replaced. Stored history is symmetric and does not need to be encrypted
again when an asymmetric algorithm is retired.

### 13.3 Policy

```
struct {
    u8     version;                # 1
    u32    serial;
    u64    issued;
    u64    expires;                # at most 90 days after issued
    u16    write_suites<1..16>;
    u16    read_suites<1..32>;
    u8     min_protocol_version;
    u16    deep_step_days;         # 0: deep steps not required
    LogKey log_keys<1..4>;
    Witness witnesses<1..32>;
    u8     witness_quorum;         # number of operators
    u8     witness_quorum_pq;      # of those, how many must have cosigned
                                   # with a post-quantum algorithm
    u8     witness_quorum_both;    # of those, how many must have cosigned
                                   # with both kinds
} Policy;

struct {
    opaque name<>;
    u8     operator;               # witnesses run by one organisation
                                   # share this number
    u8     type;                   # C2SP signature type
    opaque key<>;
} Witness;

struct {
    u8     root;                   # index of the root key
    opaque signature[34483];       # Ed25519, ML-DSA-87, SLH-DSA-SHA2-256s
} RootSignature;
```

Root signatures are computed as in section 3.1 with purpose "policy" over
the encoded policy. A policy is valid if it carries valid signatures from at
least 3 of the 5 root keys compiled into the client, its serial is not lower
than the client's, and it has not expired.

The quorum counts operators, not keys. An operator has witnessed a
checkpoint if any one of its witnesses has cosigned it, as a group with
threshold `any` in the C2SP log policy format; several cosignatures from
one operator count once. `witness_quorum` MUST NOT exceed the number of
distinct operators, and `witness_quorum_pq` and `witness_quorum_both` MUST
NOT exceed `witness_quorum` or what the listed witnesses can provide.

An operator that runs a classical and a post-quantum witness is listed with
both, under one operator number. `witness_quorum_both` counts the operators
from which a valid Ed25519 cosignature and a valid ML-DSA-44 cosignature are
both present. Set equal to the quorum, it makes every counted operator sign
twice, so that neither algorithm alone is enough to forge a quorum. The
three thresholds are all required. A checkpoint that misses one is
rejected; a client never accepts it at a lower level, and a cosignature of
a listed key that fails to verify condemns the checkpoint whatever else it
carries.

Two quorums of q operators out of n share at least 2q - n operators. A log
can show two different histories, each with a valid quorum, only if every
shared operator signs both. The production policy uses 3 of 4 independent
operators: one operator that misbehaves cannot produce two histories, and
one operator that is unreachable does not stop checkpoints. A quorum of 2
of 3 tolerates an unreachable operator but no
misbehaving one, and MUST NOT be described otherwise.

Every suite in `write_suites` MUST also be in `read_suites`, and no witness
key appears twice.

A policy can only tighten. The suites a client writes with are those in its
floor that the policy also lists; a suite the client does not implement or
that is below its floor is ignored. A policy can retire suites, raise the
minimum version and require deep steps. With `deep_step_days` set, a sender
takes a deep step on a session at least that often.

A client whose newest policy expired more than 30 days ago creates no new
sessions until it obtains a current one.

The policy authority holds no message keys and signs no device lists. If it
is compromised it can stop clients from sending and can change the log keys
and witnesses; it cannot read messages, add devices or make a client accept
a suite below its floor.

### 13.4 Root keys

A root key is an Ed25519, an ML-DSA-87 and an SLH-DSA-SHA2-256s key pair,
kept offline. Root keys sign policies and certify the log key:

```
struct {
    opaque origin<>;
    IdentityKey key;
    u64    not_before;
    u64    not_after;              # at most 90 days
} LogKey;
```

Five root keys are held by separate holders, and three must sign. Losing two
keys still leaves enough to sign; two stolen keys are not enough to forge a
policy.

Replacing the set of root keys requires a new client release. A client names
its set by

```
root_set = SHA-256(frame("EC-PQAI v1 root set", root_key[0], ..., root_key[4]))[0..16]
```

where `frame` prefixes each part with its length as a 32-bit big-endian
integer. The value is the same for every installation of a build and is sent
when the client asks for the policy, so that the service can serve the policy
of that set. It is not a credential: the client verifies whatever it receives
against its own keys.

While two sets are in use, each one signs the same encoded policy separately,
so that clients of either set follow the same log keys and witnesses. A set
is retired in three steps, each of which works without the next:

1. The set signs a last policy with a higher serial and a minimum protocol
   version above what its clients implement, and the service serves it to
   that set. A client that receives it stops writing and never returns to a
   lower serial.
2. The service stops serving the set and tells its clients to update.
3. The set signs nothing more. Its clients create no new sessions once the
   last policy has been expired for 30 days.

A service that is hostile can withhold steps 1 and 2 from a client; step 3
cannot be withheld.

### 13.5 Emergency migration

If an algorithm of the current suite is declared unsafe:

1. A policy removes the suite from `write_suites`, or requires deep steps if
   the weakness is limited to ML-KEM.
2. Clients that implement a remaining suite replace their sessions under it
   and add it to their device list entries. Clients that do not must update.
3. Devices rotate the history key over the new sessions.

Traffic recorded before the migration is not protected retroactively against
an adversary who can break every key-establishment algorithm of the old
suite. Stored history remains protected as long as that adversary did not
also record the packets that carried its content keys.

## 14. Implementation requirements

### 14.1 Storage

- Private keys, session state and history keys MUST be stored sealed under a
  key that is bound to the device, cannot be exported from its hardware, and
  is usable only while the device is unlocked.
- That storage MUST be excluded from backups, synchronisation and transfer
  to another device.
- Storage MUST provide atomic writes across several records and an exclusive
  lock per account, held across processes that share it.
- Session records are kept one per session.
- Records are encrypted under a storage key that is itself sealed by the
  hardware key and opened once when the device is unlocked. The hardware is
  not asked once per record.
- The store carries a generation number that increases with every batch of
  writes. The same number is kept outside the store, in the
  hardware-protected item that holds the sealed storage key, and is written
  there before any packet of the batch leaves the device. A store whose
  generation is lower than that number has been restored from a copy. The
  device then replaces every sending session, publishes new receive and
  setup keys, rotates the history key, and sends nothing on the sessions it
  found in the store.

### 14.2 Keys in memory

- In the applications, every operation with a private key or a secret runs
  in native code. Secrets are referred to by handles and do not enter the
  managed heap. There is no fallback to a script engine.
- Secrets are erased from memory after use.
- Implementations of the primitives MUST be constant-time with respect to
  secrets. This is a condition for release, checked on the binaries that
  ship, for each target architecture: the machine code of the functions
  that select, compare, sample or decode secrets is inspected for branches
  and conditional moves that depend on a secret, and decapsulation of valid
  and invalid ciphertexts is compared with a statistical timing test on real
  hardware. The checks are repeated whenever the compiler, the build flags
  or a cryptographic dependency changes.
- Builds without optimisation and builds for simulators MUST NOT open a
  production store.
- Nothing secret is logged.

### 14.3 Time

A device with a wrong clock may reject valid keys or use expired ones. This
affects delivery, not confidentiality. Clients SHOULD compare their clock
with the service's and warn the user about a large difference.

### 14.4 Performance

The protocol is arranged so that the user never waits for a public-key
operation.

- Sending to devices with sessions costs two HMAC computations and one
  AES-GCM operation per device, and 79 bytes per device. The send path uses
  no signature and no key encapsulation other than the steps that are due,
  at most 16.
- Creating a session is the only expensive operation: about 28 KB and a few
  milliseconds per device. It is done ahead of need (section 7.9) and never
  delays a message (section 8.4).
- A device that returns after an absence works through its queue from
  packets and hashes; content is fetched when it is shown.
- Reading history costs one key derivation and two AES-GCM operations per
  message.

Implementations SHOULD offer batch operations, so that encrypting for all
recipients, processing a page of the queue and opening a page of history are
each a single call into native code, and SHOULD create sessions on several
cores. AES MUST use the processor's AES instructions, in AES-GCM and in
FrodoKEM's matrix generation; processors without them are not supported.

### 14.5 Platforms (informative)

iOS 17 and later: secrets are encrypted to a P-256 key held in the Secure
Enclave, and the result is stored in the Keychain as accessible when
unlocked on this device only, outside backups. The P-256 operation is
classical, but the sealed data never leaves the device and whoever can read
it can already ask the enclave to open it, so a quantum computer adds no
practical path.

Android 10 (API 29) and later, 64-bit ARM: secrets are sealed with an
AES-256-GCM key in Android Keystore, in StrongBox where present and in the
trusted execution environment otherwise, marked as usable only while the
device is unlocked. Devices whose Keystore is not backed by hardware are not
supported. Application backup is disabled.

## 15. Security considerations

### 15.1 Adversaries

- The network and the service, including a service that stores everything
  and follows none of section 8.5.
- A member of a conversation acting against another member.
- A device that has been removed from an account.
- An adversary who copies the secrets of a device once and then loses
  access.
- An adversary who can break X25519 and Ed25519, one post-quantum family,
  or both, now or later, with or without recorded traffic.
- Whoever obtains the policy root keys or the log key.

### 15.2 What is claimed

For an adversary who has not held the secrets of a device of either party:

- Content and attachments are confidential and authentic.
- A message is attributed to the device that sent it, by every recipient and
  by devices that later read it from history.
- A member cannot alter another member's message or attachment.
- A device cannot be added to an account without a signature from a device
  already in it.
- An account cannot be added to a conversation that has a membership chain
  without a signature from a device of one of its administrators.

For an adversary who copied a device's secrets once:

- Messages sent on a session after its next step are confidential again,
  provided the adversary does not hold the receive key the step used. Steps
  occur at least every 7 days on sessions in use and after about 50 packets.
  A receiver's own keys are renewed every 7 days.
- History written after the next rotation of the history key is
  confidential again. Rotation occurs every 7 days.
- Keys of earlier epochs and earlier packets cannot be recomputed from the
  copied state.

### 15.3 When an algorithm fails

The table states what remains for an adversary who has not held device
secrets, unless a row says otherwise. "Transport" is content in transit or
recorded from transit; "history" is content stored on the service.

| Failure | Transport | History | Authenticity | Recovery after compromise |
| --- | --- | --- | --- | --- |
| ML-KEM | Holds: X25519 everywhere, FrodoKEM at setup | Holds | Holds | Holds against a classical adversary; deep steps restore it against a quantum one |
| ML-DSA | Holds | Holds | Holds: Ed25519 | Holds |
| X25519 and Ed25519 | Holds: ML-KEM, FrodoKEM | Holds | Holds: ML-DSA | Holds |
| Structured lattices and elliptic curves together | Holds for every session, through FrodoKEM at setup and chained roots | Holds | Signatures can be forged. Existing sessions stay authentic. Changes to device lists are still cross-checked between peers (12.5). Root keys hold | Lost with standard steps; restored once policy requires deep steps |
| All lattices and elliptic curves | Lost for recorded traffic, except sessions with a pre-shared key | The history key and capsules hold. Content whose packets were recorded is exposed through those packets | Root keys only | Lost until a new suite |
| SHA-2 collisions | Holds: HMAC and HKDF do not rely on collision resistance | Holds | Weakened wherever a hash stands for a longer value | Holds |
| SHA-3 | As if ML-KEM, ML-DSA and FrodoKEM were weakened | Holds | Holds: Ed25519 | Holds against a classical adversary |
| AES | Lost | Lost | Holds for device lists | — |
| A device identity key is stolen | Holds | Holds | That device can be impersonated until it is removed | — |
| A receive or setup private key is stolen | Sessions created to it are readable until their first step to a later key. Existing sessions are not affected | Holds | Holds | Ends when the key is replaced |
| Session state is copied | Readable until the next step | — | Whoever holds the copy can forge packets on that session until the next step | Heals |
| A history key is copied | — | Readable up to the next rotation | — | Heals |
| The service is hostile | Holds | Holds | Holds. It can delay, drop and reorder, withhold new keys and thereby delay recovery up to the lifetime of the keys in use, and keep data it was told to delete | — |
| One or two root keys are stolen | No effect | No effect | No effect | — |
| Three or more root keys are stolen | Holds | Holds | Device lists hold. Transparency can be subverted | Clients can be stopped from sending; ends with a client release that replaces the set |

### 15.4 What is not claimed

- Anonymity or unlinkability towards the service or the network. The
  service sees accounts, devices, conversations, sizes after padding, and
  times.
- Forward secrecy for history. Whoever obtains a history key and the stored
  data reads everything up to that key's rotation and everything earlier.
- Deniability of having opened a session. The setup is signed, and the
  receiver can show that signature. Message content carries no signature.
- Agreement between members. A sender can send different content to
  different members.
- Certainty that deleted or expired content is gone from a service or a
  device that does not honour deletion.
- Protection of messages when every device of an account is lost, and
  recovery of history in that case.
- Authenticity of the link between a name and an account before the users
  have compared verification codes.
- Healing while an adversary remains on the device, or after it has taken
  the identity key and acts as the device.

### 15.5 Notes on particular choices

**No signature on messages.** Authenticity comes from the pairwise packet.
This keeps messages small and gives no recipient a transferable proof of
what was said.

**No interleaved ratchet.** A ratchet that advances only when the other side
answers never advances towards devices that only read, which is most pairs
in a group. Steps driven by the sender reach every recipient. The cost is
that healing takes up to the step interval instead of one round trip; since
history heals at the same interval, a faster transport would not change what
an adversary with a copied device can read.

**One receive key for all senders.** The private part is used on
ciphertexts from many senders for up to two weeks. Its implementation must
not leak through timing; it is renewed weekly.

**Stolen prekeys.** The receiver is authenticated by its published keys,
which its identity key signs. Someone who holds those private keys but not
the identity key can read what is sent to them and nothing more: every
sending session starts with a signature.

**State restored from a copy.** A restored device may reuse message keys.
Random nonces keep that from exposing content; the packets it sends are
rejected as repeats and the session is replaced.

**One way to create a session.** A receiver could answer on a session
derived from the sender's setup and save half the setups between devices
that both send. It is left out: a single way to create a session is easier
to verify, and replies are already immediate because a device prepares its
own session when it accepts a setup.

**No receive keys published ahead of time.** A chain or schedule of future
receive keys would save a signature per device per week, but the private
parts of those keys would already be on the device, and whoever copied it
would hold them. Recovery after a compromise would take that much longer.
Each receive key is generated when it is published.

### 15.6 What the service sees

The service delivers messages, so it knows which devices exchange packets,
when, and how large the padded content is. This version does not hide that.
It does reduce what is exposed:

- The type of a message, its attachment references and its time are inside
  the encrypted content. Attachments are padded.
- A setup shows the service which device it is for, and no signature.
- Packets have one size, apart from those that carry a step or a setup.
- Key requests and session preparation follow events the service already
  observes, never what the user reads or types.
- The transparency log holds hashes. Someone who knows an account
  identifier can see when that account's device list changes, and nothing
  else.
- Notifications carry no content.

Hiding the sender from the service, keeping group membership private and
resisting traffic analysis need delivery tokens, anonymous credentials and
measures at the network level. They are planned as a separate layer and are
not claimed here.

### 15.7 Invariants

Properties that hold in every state. Each is checked by a test, a decoder
rule or a lemma of the formal model, and a change that breaks one is a
defect whatever else it achieves.

1. The service never holds a private key, a content key or a history key.
2. No fallback removes a component of a suite. A setup or step that lacks
   one cannot be encoded or decoded.
3. A suite that policy has retired is not used to write.
4. A restored store sends nothing on the sessions it contains.
5. A device enters an account only through an entry signed by a device
   already in it, or through a new era.
6. A policy with a lower serial than the one held is never applied.
7. Nothing received over the network extends the suites a client writes
   with.
8. An operation that fails returns an error and no data. There is no path
   that returns unauthenticated plaintext.
9. A witness operator counts once towards a quorum.
10. A signature of an unknown type satisfies no requirement.
11. A packet, setup or entry that is rejected changes no state.
12. A device never sends to an account that the membership chain it holds
    for the conversation does not make a member (section 8.7).

## 16. Constants

| Constant | Value |
| --- | --- |
| Devices per account | 5 |
| Recipient devices per message | 504 |
| Members per conversation, changes per membership entry | 100, 100 |
| Content body | 1 MiB |
| Receive key lifetime, renewal | 14 days, 7 days |
| Setup key lifetime, renewal | 90 days, 30 days |
| Step threshold | uniform in 45 to 55 packets |
| Step interval | 7 days |
| Steps per outgoing message | 16 |
| Stored message keys per session, lifetime | 1,000, 30 days |
| Waiting packets per session, lifetime | 64, 7 days |
| Receiving sessions kept per sender device | 4 |
| History key rotation | 7 days |
| Policy lifetime, grace | 90 days, 30 days |
| Witness freshness | 24 hours |
| Witness quorum in production | 3 of 4 operators |
| Setups processed from unverified accounts | 20 an hour |
| Setups from other enrolled devices of the same account | 20 an hour, shared across those devices |
| Checkpoint interval | 2 minutes |
| Attachment chunk | 65,536 bytes |
| Clock tolerance | 5 minutes |

Sizes in bytes: X25519 key 32; ML-KEM-1024 key and ciphertext 1,568;
FrodoKEM-1344 key 21,520 and ciphertext 21,696; Ed25519 signature 64;
ML-DSA-87 key 2,592 and signature 4,627; SLH-DSA-SHA2-256s signature 29,792;
hybrid signature 4,691; published receive key with signature about 6,400;
published setup key with signature about 27,900; device list `add` entry
about 7,500; packet with a content key 79; capsule 64.

Creating a session costs about 28 KB sent and, the first time, about 34 KB
fetched for the receiver's keys. This happens once per pair of devices and
direction.

## 17. Conformance

An implementation is tested against:

- the known-answer vectors of each primitive's standard and the Wycheproof
  vectors;
- vectors for every structure, hash and derivation in this document,
  generated by two independent implementations;
- negative vectors: one for every field that a transcript binds, every
  bound, every version and suite check;
- state-machine traces: loss, reordering, repetition, restored state,
  session replacement, rotation races, removal during delivery;
- a symbolic model of setup, steps, messages, linking, history rotation,
  device lists, removal of a device and transparency, with lemmas for
  secrecy, authentication, agreement on identities, forward secrecy and
  recovery after compromise. Models of these eight parts exist and their
  lemmas verify; eras, the checks between peers and membership chains
  (section 8.7) are not modelled yet;
- migration drills in a laboratory: an algorithm declared unsafe, a forged
  policy, an attempted downgrade, old clients, devices offline during a
  migration.

## 18. Open issues

1. Proof of the three-component key derivation of section 7.2 in the
   computational model, and its alignment with the generic hybrid KEM
   framework under discussion in the CFRG.
2. The standardised pairings at this security level use P-384 and Ed448. This
   draft keeps X25519 and Ed25519. To be settled with the reviewers.
3. FrodoKEM-1344 against FrodoKEM-976, to be decided by measurement on
   phones. The first implementation uses the reference code of the
   algorithm's authors with one change for constant-time behaviour
   (section 14.2); that behaviour still has to be checked on the ARM64
   binaries.
4. One signature for all the setups created together, with a short proof
   for each recipient, to save signing time when many sessions are created
   at once.
5. Hiding the sender from the service and keeping group membership private
   (section 15.6).
6. A stored SLH-DSA signature on device list entries, fetched only when
   lattice signatures are distrusted.
7. (Closed.) The Ed25519 and ML-DSA-44 cosignatures have been checked
   against those of deployed public witnesses.
8. What is claimed while fewer than four independent witness operators
   offer production service (section 13.3).
9. (Closed.) Root keys are replaced with a client release, and two sets can
   be served side by side (section 13.4).
10. Mixing a secret exchanged when two users verify each other in person
    into their sessions.
11. (Closed.) Conversation membership is bound to device identities
    (section 8.7).

## 19. References

- FIPS 180-4, Secure Hash Standard
- FIPS 197, Advanced Encryption Standard
- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard
- FIPS 204, Module-Lattice-Based Digital Signature Standard
- FIPS 205, Stateless Hash-Based Digital Signature Standard
- NIST SP 800-38D, Galois/Counter Mode
- NIST SP 800-56C Rev. 2, Key-Derivation Methods in Key-Establishment Schemes
- ISO/IEC 18033-2:2006/Amd 2:2026
- RFC 2104, HMAC
- RFC 5869, HKDF
- RFC 6962, Certificate Transparency
- RFC 7748, Elliptic Curves for Security
- RFC 8032, Edwards-Curve Digital Signature Algorithm
- RFC 8937, Randomness Improvements for Security Protocols
- RFC 9420, The Messaging Layer Security Protocol
- C2SP: tlog-checkpoint, tlog-witness, tlog-cosignature, signed-note
- Perrin, Marlinspike. The Double Ratchet Algorithm
- Alwen, Coretti, Dodis. The Double Ratchet: Security Notions, Proofs, and
  Modularization. EUROCRYPT 2019
- Giacon, Heuer, Poettering. KEM Combiners. PKC 2018
- Albertini et al. How to Abuse and Fix Authenticated Encryption Without Key
  Commitment. USENIX Security 2022
- Hoang, Reyhanitabar, Rogaway, Vizár. Online Authenticated-Encryption and
  its Nonce-Reuse Misuse-Resistance. CRYPTO 2015
- Nikitin et al. Reducing Metadata Leakage from Encrypted Files and
  Communication with PURBs. PETS 2019
<!-- public-citations -->
- Cryptography Incident Review Group. Initial Assessment of Anthropic's
  Findings on Lattice Cryptography. November 2026
- Anthropic. Galactic quasi-polynomial quantum algorithms for integral and
  module lattices. November 2026.
  https://github.com/anthropics/formal-math/blob/main/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf
- Anthropic. Approximate search SVP reduces to SIS and SIVP and, quantumly,
  to LWE and GapSVP. November 2026.
  https://github.com/anthropics/formal-math/blob/main/lattices/papers/02-search-svp-to-sis-and-lwe.pdf
- Anthropic. A converse of the dual attack, and a quantum equivalence of SIVP
  and LWE at small noise rates. November 2026.
  https://github.com/anthropics/formal-math/blob/main/lattices/papers/03-converse-of-the-dual-attack.pdf
- Anthropic. Public-key encryption from GapSVP within Õ(n), classically: an
  adaptive reduction to decision LWE in dimension kn with exponential modulus.
  November 2026.
  https://github.com/anthropics/formal-math/blob/main/lattices/papers/04-pke-from-gapsvp-classical.pdf
<!-- /public-citations -->

## Appendix A. One-shot envelopes

Some uses outside messaging encrypt a single payload to a published key
without keeping a session, for example granting a profile key to a contact
or delivering a notice to an account. They use the setup of section 7.2
with three changes.

- The recipient key is any structure with the fields of a setup key, signed
  by the identity it belongs to. The caller states which identity it
  expects.
- The transcript also covers a context given by the caller, naming the
  application, the purpose and the objects involved:

  ```
  th = H(frame(L("envelope"), encode(SetupHeader),
               recipient_identity_key_id, context))
  ```

- No session is derived. The sealed part carries the sender, the signature
  and the payload:

  ```
  sig    = HybridSign(sender identity, "envelope",
                      frame(th, sender_identity_key_id, H(payload)))
  sealed = Seal(k, nonce, th, sender_identity_key_id || sig || payload)
  ```

The receiver applies the checks of section 7.3 that concern keys, time,
signature and replay, and returns the payload together with the verified
sender. An envelope cannot be taken for a setup or the reverse: the labels
differ.
