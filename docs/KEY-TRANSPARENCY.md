# Key Transparency

The library exposes three complementary layers:

1. A private event transcript with opaque account and device commitments, a monotonic sequence and
   hybrid-signed checkpoints.
2. An RFC 6962 append-only Merkle tree with inclusion proofs, consistency proofs and C2SP signed
   checkpoints for interoperable public witnessing.
3. An authenticated current-state map whose root is committed by every new log entry. Membership
   proofs show whether an identity is currently active or revoked at the checkpoint being verified.

The public commitment-only log need not publish account names or device identifiers.
The SDK identity-binding service still signs literal account/device mappings and therefore knows
those relationships; authorized lookup material also reveals identities to its recipients.
Applications should publish only a 32-byte commitment for each canonical private event. An
authorized identity lookup returns the event preimage and its inclusion proof to the client that is
allowed to inspect that identity. That response should include both the activation inclusion proof
and a membership proof against the current-state root anchored by the latest log entry.

## Append

`appendRfc6962Entry` accepts the current frontier, current tree size and one opaque event
commitment. It returns the next root, frontier and every perfect-subtree node created by the append.
Persist the event, created nodes and updated frontier in the same serializable database transaction
as the identity change.

The frontier makes append cost logarithmic. Persisted nodes allow proofs to be assembled without
loading the complete history.

## Current state

An inclusion proof only establishes that an activation or revocation was recorded at some point.
It does not establish the current status by itself. Use `keyTransparencyStateNodeHash` to construct
an authenticated ordered map keyed by opaque identity commitments. Store the exact event payload
commitment with the node action and child hashes, and commit the resulting root with
`keyTransparencyLogEntry`. The payload commitment prevents a later activation of the same key from
authenticating an older account/device binding. This event-bound node is the v3 state transcript;
proof producers must regenerate current-state roots and include each parent event commitment.

For an identity lookup, verify:

- inclusion of the requested activation entry;
- inclusion of the latest entry that anchors the current-state root;
- an `ACTIVATE` membership proof for that exact activation event against that exact root;
- one common signed checkpoint and witness policy for both inclusion proofs.

`verifyKeyTransparencyStateMembership` verifies the portable proof. Tree balancing, transactional
storage and authorization of private lookup material remain application responsibilities. Proofs
must follow strict lexicographic key ordering and are limited to 256 parent steps, so one signed
root cannot authenticate conflicting states for the same identity key.

## Checkpoint

Create a checkpoint with a stable HTTPS origin, tree size and root hash. Sign its C2SP note with a
dedicated Ed25519 log key. Keep the log key separate from device identities and expose its verifier
key through a pinned application release and an authenticated public metadata endpoint.

The hybrid checkpoint is an additional application signature. It does not replace the C2SP log
signature expected by interoperable witnesses.

## Witnessing

Submit each new signed checkpoint and the required consistency proof to independent witnesses.
Store and serve their timestamped cosignatures with the checkpoint. Clients verify:

- the log signature;
- the configured witness quorum;
- consistency with the last locally accepted checkpoint;
- inclusion of the identity event they are about to trust;
- the authenticated current state of that identity.

An unavailable witness should not invalidate an already verified identity. A new identity or key
rotation should remain pending until the configured witness policy is satisfied. Conflicting roots
for the same origin and size are evidence of equivocation and must fail closed for affected identity
changes.

## Gossip

Clients should exchange the latest accepted origin, size and root through authenticated end-to-end
encrypted messages. A client rejects a smaller size and reports a different root at the same size.
When one checkpoint is newer, it requests and verifies an RFC 6962 consistency proof before
advancing local trust.

## Retention

The append-only log survives account and device deletion. Its public entries are opaque hashes and
cannot be removed without invalidating subsequent checkpoints. Private lookup material may be
deleted under the product retention policy; previously published commitments remain non-reversible
when commitments are derived with a secret, domain-separated key.


## Freshness and revocation

Proofs establish active membership at the supplied checkpoint, not that no later revocation exists.
The SDK counts witness signatures toward new trust only within `maximumWitnessAgeSeconds`
(default 24 hours). Require an authenticated recent head and a current witness quorum according
to the deployment's revocation policy. Witness-outage continuity for previously trusted identities
can return `quorumMet: false`; it must not be described as current revocation verification. A new
installation or trust reset has no prior head and needs fresh external trust. An append-only
consistency proof alone cannot prove that the relay supplied the latest checkpoint.
