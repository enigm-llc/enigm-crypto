# Security assessment of the development candidate for the 1.0.x releases

Assessment date: 2026-10-09. Scope: repository source, SDK state boundaries, documented protocol,
locked dependencies, packed artifacts, public examples and release workflow. This is an engineering
review with regression tests, not an independent cryptographic audit, penetration-test certification,
formal proof or guarantee of anonymity. No live production system was attacked or modified.

The scope is the encryption library: confidentiality and integrity of encrypted content, key lifecycle,
authenticated identities/signatures, strict encoding, state persistence and package integrity. IP hiding,
account management, anonymous transport, server routing and push infrastructure are outside this scope.
The metadata observations below bound the library's claims; they do not require redesigning backend
infrastructure before publishing a correctly scoped E2EE library.

## Findings and disposition

| Finding | Disposition | Remaining boundary |
| --- | --- | --- |
| Clear participant/account/device/session metadata in message SDK | Explicitly documented; existing wire format preserved | Blocks a claim that service operators cannot identify/link participants |
| Valid historical witness signatures could bootstrap trust indefinitely | Freshness window added; default 24 hours, configurable | Required fresh witness mode rejects continuity and zero quorum; globally latest-head discovery still requires an independent authenticated head |
| Untrusted base64 decoded before object size limits | Bounded decoding added to SDK device, binding and message paths | Attachment decoding now has explicit bounds; host must still bound downloads, network parsing and low-level inputs |
| Delimiter-based session locator can alias identifier tuples | SDK rejects delimiter-bearing/oversized identifiers before deriving contexts | Historical unsupported identifiers need an explicit migration; no silent rewrite of ciphertext contexts |
| SDK recovery allows historical content-key decryption and repeated reads | Documented as intentional recoverable-history behavior | Retained recovery/session compromise and delivery deduplication remain distinct from primitive ratchet security |
| Version/tag mismatch and missing GitHub release repository context | Release metadata guard and explicit repository context added | Tag/main/environment protection and authorized maintainers must be configured externally |
| Public examples relied on private source paths | Examples use public imports and are verified as packed consumers | Demonstration in-memory stores and simulated trust are not production adapters |

Freshness prevents a ten-year-old witnessed proof from establishing new trust, but a 24-hour window
still permits a bounded stale-head interval. It does not prove that no newer revocation exists.
Applications requiring current status must require fresh quorum and an authenticated recent head;
witness-outage continuity must not be misrepresented as that guarantee.

Input restrictions are a compatibility change for formerly accepted unsafe SDK identifiers: `:`/`|`,
empty identifiers and identifiers longer than 256 code units are rejected. Existing larger messages
require a configured `maximumMessageBytes`; the SDK accepts up to 32 MiB. Normal supported inputs
retain identical cryptographic transcripts and wire bytes. Do not reset keys/state to bypass these
errors; migrate unsupported historical inputs through an explicitly reviewed policy.

## Follow-up review of 1.0.0 (2026-12-05) and disposition in 1.0.1

A second engineering review of the `1.0.0` commit (`83c32ab`) found one source-confirmed defect and
several integration dependencies. Like the first review, it is not an independent cryptographic audit.

| Finding | Disposition in 1.0.1 | Remaining boundary |
| --- | --- | --- |
| iOS JSI bridge accepted `NaN` view bounds, bypassing range checks before a native pointer was formed (undefined behaviour reachable from JavaScript in the same runtime) | Bounds must be finite, integral, non-negative and inside the real `ArrayBuffer`; all arguments are read before any pointer is resolved. Unit tests and a real-Hermes harness run under ASan/UBSan in CI and release gates; the harness reproduces the original defect as a UBSan abort | Exploitation was not attempted on a device; physical-device bridge acceptance remains part of release evidence |
| Message SDK sealed new sessions to directory-supplied identities without a transparency proof, delegating that check to the host | `encryptMessage` requires and verifies a transparency proof with fresh witness quorum for every new recipient session; tests cover substitution of identity, key, account and device and stale or quorumless proofs | Freshness is bounded by the witness window, not a globally latest head; witness independence and an authenticated proof source are deployment obligations |
| Atomicity, serialization, backup-restore and crash behaviour of host storage cannot be shown by the library | Shipped adapter conformance checks and documented on-device procedures | Results must be produced on each target device for each release |
| `curve25519-dalek 5.0.0` (RUSTSEC-2026-0620, AVX-512 backend on x86_64) | Updated to 5.1.0; `cargo audit` gates CI and releases; every build of a shipped binary (iOS frameworks, WebAssembly, Android) ignores ambient Cargo environment and refuses any Cargo config file that could change the backend | The shipped aarch64 iOS framework did not use the affected backend |
| EC-PQAI core bundled SQLite through `libsqlite3-sys 0.38.2` (RUSTSEC-2026-0459, CVE-2026-119375) and used `serde_json 1.0.145` in its tests (RUSTSEC-2026-0649, RUSTSEC-2026-0650) | `rusqlite` 0.41.1 with `libsqlite3-sys` 0.39.1, `serde_json` 1.0.157; `cargo audit` of `core/Cargo.lock` gates CI and releases | Exploitability through the device store was not assessed; the store is local and encrypted by the host's storage key |
| Private release markers were reconstructable from the public repository | Moved to a repository secret required by release workflows | Historical public references are outside the package and must be reviewed separately |
| Status documents described an earlier candidate | Updated for `1.0.0` (GitHub release only, unsupported) and `1.0.1` | No certification or independent review is claimed |

A further automated security review of `83c32ab` reported the following findings; their patches were
integrated into the `1.0.1` candidate with regression tests. It is not an independent cryptographic
audit either.

| Finding | Disposition in 1.0.1 | Remaining boundary |
| --- | --- | --- |
| Device-only session locators let a message to another account's device with a colliding identifier reuse a different recipient's session | Sessions are addressed by both accounts and devices, record and check their recipient identity, and packets for another account are rejected; tests show the previous code reused Bob's session for Carol | Device-only sessions created before this change remain readable for inbound messages with an authenticated sender |
| Transparency checkpoint and witnessed trust were separate writes, so an interruption or partial reset could leave trust usable without its checkpoint | Trust is stored in the checkpoint record; trust without a checkpoint grants nothing; resets migrate legacy trust before deleting; tests reproduce both states and fail on the previous code | Legacy trust records are read until the next checkpoint write or reset |
| Wiping a predecessor session state zeroed secrets still referenced by its successor | Each transition returns a state that owns every retained buffer; a regression test wipes predecessors across sends, replies and skipped keys, and a reproduction showed zeroed successor keys on the previous code | Callers must still wipe each predecessor exactly once |
| Current transparency state could reactivate a revoked account/device binding when the same key was activated again | State nodes and proof paths commit to the exact event payload (v3 transcript); the verifier requires the membership event to match the proven activation; an independently computed known-answer vector is tested | Proof producers must emit v3 roots and proofs before clients adopt `1.0.1` |
| npm staging rebuilt the package from the tag instead of publishing the protected, attested release artifact | `publish.yml` downloads the release tarball, requires `release.yml` SLSA provenance for the tag and commit, requires the SBOM to equal the SBOM `release.yml` attested, and stages that exact file; a test pins these steps | Maintainers still review the staged package before approval |
| Default attachment limit and full-string decoding allowed high memory use on mobile | 8 MiB default, explicit limit up to 128 MiB, streaming UTF-8 base64 decoding (differentially tested against the previous decoder) | Hosts must bound downloaded files before decryption |

## Review of the EC-PQAI core before its first release (2026-12-08)

A review of the EC-PQAI core (`core/`), its bindings and the TypeScript driver, before the protocol
is released. Each finding was reproduced by a test that fails on the previous code.

| Finding | Disposition | Remaining boundary |
| --- | --- | --- |
| Packets for sessions a sender invents were kept waiting without a bound on the number of sessions, so any sender could fill the receiver's store with 64 packets per invented session for 7 days; a packet larger than a waiting record can hold was stored and made the record unreadable | At most 4 sessions with waiting packets per sender device, as for receiving sessions (section 7.8), each with at most 64 packets; packets over 64 KiB are refused before they are stored; a packet tried again keeps the time it first arrived, so it expires on time however often its sender writes; expired sessions, dropped peers and forgotten messages clear the index | A sender with many devices or accounts still gets 4 × 64 packets per device; the service's limits on devices and accounts bound the total |
| A device whose setup failed its signature check was marked as ignored for an hour, but its packets were still kept waiting, the forged one included, and later packets of it were still processed | Packets of an ignored device, and of a device removed from its account, are refused before any setup is processed or anything is stored, and right after a setup check marks the device ignored; a test forges Alice's device with another identity | A service can still make a genuine device ignored for an hour by delivering a forged setup in its name; it can withhold that device's messages anyway |
| A message whose setup could not be checked yet (the sender's list not fetched, or the hourly limit on setups from unknown accounts reached) was reported as waiting but not kept, while the driver acknowledged it to the service: the message was lost | The packet is kept under the waiting limits and `retry` checks its setup again, counted against the limit for unknown accounts; a message that opened meanwhile is not reported twice. The packet of a deleted message is kept the same way, since the session it sets up is needed by every later packet once the sender stops attaching the setup | A retried setup always counts as one from an unknown account, so while that limit is reached a contact's first message can wait up to an hour longer |
| The driver remembered which sessions had packets waiting only in memory, so after the application restarted the packets the core kept were never tried again | The core lists the sessions of a peer with packets kept (`waitingSessions`, operation 128) and the driver retries those after each packet of that peer; a driver test starts with the core already holding a packet | Packets are retried when their sender sends again or its list is fetched, as before |
| Detached packets (steps, session controls, history keys, verified marks) that had to wait were not kept, and the driver acknowledged them: a lost step left the later messages of its epoch unreadable, a lost history key left the device without the account's history | `receiveDetached` keeps a waiting packet under the same limits; `retryDetached` (operation 129) processes the kept ones in order, and the driver alternates it with `retry` until neither brings anything | — |
| The EC-PQAI JSI binding (`cpp/EcpqaiJsi.cpp`, iOS and Android) accepted `NaN` view bounds and operation numbers: every comparison with `NaN` is false, so the bounds check passed and the value was converted to an integer, which is undefined behaviour before a native pointer was formed (the defect fixed in the primitive engine's bridge in 1.0.1) | View bounds must be finite, integral, non-negative and inside the buffer, read after every getter has run; operations must be integers from 0 to 65535. The Hermes harness checks `NaN`, infinities, fractions, negatives and overflow, reproduced the original defect as a UBSan abort, and now runs with pinned, checksum-verified Hermes and React Native artifacts in CI and release gates | Physical-device runs of the binding remain part of release evidence |
| The store path given to `create`, `join` and `open` reached `Store::open` as written, so a relative path or a `..` step opened or created a file outside the directory the application meant (Semgrep `tainted-path`) | The path must be absolute, name a file, and contain no `.` or `..` step and no NUL; anything else is an input error before any file is touched. The application still chooses the directory | The core does not resolve symbolic links; the application's data directory must not be writable by others |

## Review areas

- Hybrid identities, signed prekeys, conventional and sender-sealed envelopes, version/suite/context binding.
- Canonical base64 and strict UTF-8, invalid/truncated/overlong sequences and BOM handling.
- Sender account/device attribution at bootstrap and established receives, including recovery.
- Authenticated persistence before ratchet commit, failed writes, account isolation and transfer conflicts.
- One-time key lifecycle, secure entropy requirements and independently owned secret buffers.
- Transparency inclusion, active membership, consistency, rollback/equivocation, witness quorum and freshness.
- Group epoch rotation, recovery tradeoffs and bounded untrusted inputs.
- Published file allowlist, license notices, public imports, package consumers, deterministic rebuilt tarballs,
  lockfile integrity, registry signatures/attestations, SBOM and least-privilege release permissions.

The regression suite covers negative mutations and boundary cases; exact protocol/signature snapshots
are compared across ESM/CJS/React Native. The Hermes VM checks cold imports without text globals,
transparency-verified bootstrap/established sessions and binary attachments, and a separate Hermes
harness exercises the native JSI binding with forged and boundary inputs. Real device acceptance remains
separate. Test counts and CI results are release evidence, not a measure of cryptographic assurance.

The dependency audit on the assessment date reported no known vulnerabilities in the locked graph.
The local signature check verified 13 installed registry signatures and 5 attestations. This is a
point-in-time check of installed platform-specific dependencies, not evidence that dependencies or
the composed protocol are vulnerability-free. Re-run both checks for each release.

## Residual risks and release boundaries

The message SDK does not meet server-blind participant anonymity. Its binding authority knows account/
device mappings, clear key packets disclose relationships, and network/provider metadata remain
observable. See [Privacy](PRIVACY.md). Meeting that objective requires a new reviewed protocol and
coordinated host design outside this release scope; encryption or hashing alone does not establish it.

Independent cryptographic/state-machine/side-channel review is required before a stable release.
JavaScript secret erasure is best effort, attachment operations buffer entire files, secure storage
and lock correctness are host obligations, and retained history-recovery secrets weaken historical
forward secrecy. A compromised endpoint, hostile host adapters, inaccurate clocks, leaked backups or
metadata-observing service are outside the library's content-confidentiality guarantee.

Publication also depends on namespace ownership, maintainer 2FA, configured npm OIDC trust and
protected GitHub environments/tags. Their existence cannot be inferred from source checks. A package
can be a verified E2EE library without providing network or participant anonymity. Host anonymity is
not a library release requirement. Do not label this review as independent certification or the
package as fully anonymous; independent cryptographic review still remains required.
