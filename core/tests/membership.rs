//! Membership chains of conversations (section 8.7), against signers given by the test.

use std::collections::BTreeMap;

use ecpqai_core::membership::{entry_hash, Accepted, Change, Entry, Membership, Observation, Role, Signer, Signers, CHANGES_MAX, MEMBERS_MAX, PURPOSE};
use ecpqai_core::{signature, Error, SUITE};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000_000;
const CONVERSATION: [u8; 16] = [0xc0; 16];

fn account(tag: u8) -> Vec<u8> {
    vec![tag; 16]
}

fn device(tag: u8) -> [u8; 16] {
    [tag ^ 0x80; 16]
}

struct Key {
    private: signature::PrivateKey,
    public: Vec<u8>,
}

fn key(tag: u8) -> Key {
    let private = signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x5a; 32]) };
    let public = signature::public_key(&private).unwrap();
    Key { private, public }
}

/// How the test says each signing device stands.
#[derive(Clone, Copy)]
enum Standing {
    Active,
    Retired,
    Fetch,
    Unknown,
}

/// A signing device: its account and device identifier.
type Device = (Vec<u8>, [u8; 16]);

#[derive(Default)]
struct Directory(BTreeMap<Device, (Standing, Vec<u8>)>);

impl Directory {
    fn set(&mut self, tag: u8, standing: Standing) {
        self.0.insert((account(tag), device(tag)), (standing, key(tag).public));
    }
}

impl Signers for Directory {
    fn signer(&self, entry: &Entry) -> Result<Signer, Error> {
        match self.0.get(&(entry.signer_account_id.clone(), entry.signer_device_id)) {
            Some((Standing::Active, identity)) => Ok(Signer::Active(identity.clone())),
            Some((Standing::Retired, _)) => Ok(Signer::Retired),
            Some((Standing::Fetch, _)) => Ok(Signer::Fetch),
            Some((Standing::Unknown, _)) | None => Err(Error::Rejected),
        }
    }
}

fn add(tag: u8, role: Role) -> Change {
    Change::Add { account_id: account(tag), role }
}

fn remove(tag: u8) -> Change {
    Change::Remove { account_id: account(tag) }
}

/// Signs an entry by `signer` that continues `chain`.
fn entry(chain: &[(Vec<u8>, Vec<u8>)], signer: u8, time: u64, changes: Vec<Change>) -> (Vec<u8>, Vec<u8>) {
    let (seq, previous) = match chain.last() {
        Some((encoded, signed)) => (Entry::decode(encoded).unwrap().seq + 1, entry_hash(encoded, signed)),
        None => (0, [0u8; 64]),
    };
    let entry = Entry { suite: SUITE, conversation_id: CONVERSATION.to_vec(), seq, previous, signer_account_id: account(signer), signer_device_id: device(signer), signer_era: 0, signer_seq: 0, signer_head: [0; 16], time, changes };
    let key = key(signer);
    let signed = entry.sign(&key.private, &key.public, &[seq as u8; 32]).unwrap();
    (entry.encode().unwrap(), signed)
}

fn reads(suite: u16) -> bool {
    suite == SUITE
}

fn accept(held: Option<&Membership>, entries: &[(Vec<u8>, Vec<u8>)], signers: &Directory) -> Result<Accepted, Error> {
    Membership::accept(held, &CONVERSATION, entries, reads, signers, NOW)
}

fn applied(result: Result<Accepted, Error>) -> Membership {
    match result.unwrap() {
        Accepted::Applied(state) => state,
        other => panic!("not applied: {other:?}"),
    }
}

fn everyone_active() -> Directory {
    let mut directory = Directory::default();
    for tag in 1..=4 {
        directory.set(tag, Standing::Active);
    }
    directory
}

/// Alice founds the conversation with Bob as a member and Carol as an administrator.
fn founded() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![entry(&[], 1, NOW, vec![add(1, Role::Administrator), add(2, Role::Member), add(3, Role::Administrator)])]
}

#[test]
fn entries_round_trip_and_decoders_are_strict() {
    let (encoded, signed) = &founded()[0];
    let decoded = Entry::decode(encoded).unwrap();
    assert_eq!(decoded.encode().unwrap(), *encoded);
    assert_eq!(decoded.changes.len(), 3);
    assert!(signature::verify(&key(1).public, PURPOSE, encoded, signed));

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(Entry::decode(&trailing), Err(Error::Input));
    let mut version = encoded.clone();
    version[0] = 2;
    assert_eq!(Entry::decode(&version), Err(Error::Input));
    // A removal names no role.
    let mut removal = Entry { changes: vec![remove(2)], ..decoded.clone() }.encode().unwrap();
    *removal.last_mut().unwrap() = 1;
    assert_eq!(Entry::decode(&removal), Err(Error::Input));
    // Between one and a hundred changes; identifiers within their bounds.
    assert_eq!(Entry { changes: Vec::new(), ..decoded.clone() }.encode(), Err(Error::Input));
    let many: Vec<Change> = (0..=CHANGES_MAX).map(|index| Change::Add { account_id: vec![index as u8; 16], role: Role::Member }).collect();
    assert_eq!(Entry { changes: many, ..decoded.clone() }.encode(), Err(Error::Input));
    assert_eq!(Entry { conversation_id: vec![1; 15], ..decoded.clone() }.encode(), Err(Error::Input));
    assert_eq!(Entry { changes: vec![Change::Add { account_id: vec![1; 65], role: Role::Member }], ..decoded }.encode(), Err(Error::Input));
}

#[test]
fn the_founder_administers_and_members_are_applied_in_order() {
    let signers = everyone_active();
    let state = applied(accept(None, &founded(), &signers));
    assert_eq!(state.seq, 0);
    assert_eq!(state.role(&account(1)), Some(Role::Administrator));
    assert_eq!(state.role(&account(2)), Some(Role::Member));
    assert_eq!(state.role(&account(3)), Some(Role::Administrator));
    assert!(!state.is_member(&account(4)));
    assert_eq!(Membership::decode(&state.encode()).unwrap(), state);

    // The first change must add the signer as an administrator, and the first entry only adds.
    let as_member = vec![entry(&[], 1, NOW, vec![add(1, Role::Member), add(2, Role::Member)])];
    assert_eq!(accept(None, &as_member, &signers), Err(Error::Rejected));
    let someone_else = vec![entry(&[], 1, NOW, vec![add(2, Role::Administrator)])];
    assert_eq!(accept(None, &someone_else, &signers), Err(Error::Rejected));
    let removes = vec![entry(&[], 1, NOW, vec![add(1, Role::Administrator), remove(1)])];
    assert_eq!(accept(None, &removes, &signers), Err(Error::Rejected));
    let twice = vec![entry(&[], 1, NOW, vec![add(1, Role::Administrator), add(2, Role::Member), add(2, Role::Member)])];
    assert_eq!(accept(None, &twice, &signers), Err(Error::Rejected));
}

#[test]
fn only_administrators_change_membership_and_members_may_leave() {
    let signers = everyone_active();
    let mut chain = founded();
    let held = applied(accept(None, &chain, &signers));

    // Bob is a member: he cannot add Dave, nor make himself an administrator.
    let by_member = entry(&chain, 2, NOW, vec![add(4, Role::Member)]);
    assert_eq!(accept(Some(&held), &[by_member], &signers), Err(Error::Rejected));
    let promotes_himself = entry(&chain, 2, NOW, vec![Change::Role { account_id: account(2), role: Role::Administrator }]);
    assert_eq!(accept(Some(&held), &[promotes_himself], &signers), Err(Error::Rejected));
    // Nor remove someone else together with himself.
    let leaves_with_carol = entry(&chain, 2, NOW, vec![remove(2), remove(3)]);
    assert_eq!(accept(Some(&held), &[leaves_with_carol], &signers), Err(Error::Rejected));
    // Dave, who is not a member, cannot sign anything.
    let outsider = entry(&chain, 4, NOW, vec![add(4, Role::Member)]);
    assert_eq!(accept(Some(&held), &[outsider], &signers), Err(Error::Rejected));

    // Carol, an administrator, adds Dave; Bob then leaves on his own.
    chain.push(entry(&chain, 3, NOW + 1, vec![add(4, Role::Member)]));
    chain.push(entry(&chain, 2, NOW + 2, vec![remove(2)]));
    let state = applied(accept(Some(&held), &chain, &signers));
    assert_eq!(state.seq, 2);
    assert!(state.is_member(&account(4)));
    assert!(!state.is_member(&account(2)));
    assert!(state.was_member(&account(2)));
    assert!(!state.was_member(&[9; 16]));

    // A role change must change the role.
    let same_role = entry(&chain, 1, NOW + 3, vec![Change::Role { account_id: account(4), role: Role::Member }]);
    assert_eq!(accept(Some(&state), &[same_role], &signers), Err(Error::Rejected));
    let not_member = entry(&chain, 1, NOW + 3, vec![remove(2)]);
    assert_eq!(accept(Some(&state), &[not_member], &signers), Err(Error::Rejected));
}

#[test]
fn an_administrator_always_remains_while_there_are_members() {
    let signers = everyone_active();
    let mut chain = vec![entry(&[], 1, NOW, vec![add(1, Role::Administrator), add(2, Role::Member)])];
    let held = applied(accept(None, &chain, &signers));
    // Alice cannot leave Bob without an administrator, nor demote herself.
    let leaves = entry(&chain, 1, NOW, vec![remove(1)]);
    assert_eq!(accept(Some(&held), &[leaves], &signers), Err(Error::Rejected));
    let demotes = entry(&chain, 1, NOW, vec![Change::Role { account_id: account(1), role: Role::Member }]);
    assert_eq!(accept(Some(&held), &[demotes], &signers), Err(Error::Rejected));
    // She can once Bob administers too; and the last member may leave an empty conversation.
    chain.push(entry(&chain, 1, NOW, vec![Change::Role { account_id: account(2), role: Role::Administrator }, remove(1)]));
    chain.push(entry(&chain, 2, NOW, vec![remove(2)]));
    let state = applied(accept(Some(&held), &chain[1..], &signers));
    assert!(state.members.is_empty());
    assert_eq!(state.former, vec![account(1), account(2)]);
}

#[test]
fn a_conversation_holds_at_most_a_hundred_members() {
    let signers = everyone_active();
    let mut changes = vec![add(1, Role::Administrator)];
    changes.extend((1..MEMBERS_MAX as u16).map(|index| Change::Add { account_id: [&index.to_be_bytes()[..], &[0xee; 14]].concat(), role: Role::Member }));
    let chain = vec![entry(&[], 1, NOW, changes)];
    let held = applied(accept(None, &chain, &signers));
    assert_eq!(held.members.len(), MEMBERS_MAX);
    let one_more = entry(&chain, 1, NOW, vec![add(4, Role::Member)]);
    assert_eq!(accept(Some(&held), &[one_more], &signers), Err(Error::Rejected));
}

#[test]
fn the_chain_must_continue_and_be_signed() {
    let signers = everyone_active();
    let chain = founded();
    let held = applied(accept(None, &chain, &signers));

    // A forged signature, a signature by another key, a missing signature.
    let (encoded, mut signed) = entry(&chain, 1, NOW, vec![add(4, Role::Member)]);
    signed[10] ^= 1;
    assert_eq!(accept(Some(&held), &[(encoded.clone(), signed)], &signers), Err(Error::Rejected));
    let other = key(9);
    let foreign = signature::sign(&other.private, &other.public, PURPOSE, &encoded, &[1; 32]).unwrap();
    assert_eq!(accept(Some(&held), &[(encoded.clone(), foreign)], &signers), Err(Error::Rejected));
    assert_eq!(accept(Some(&held), &[(encoded, Vec::new())], &signers), Err(Error::Rejected));

    // An entry that skips a position, or names another previous entry.
    let next = entry(&chain, 1, NOW, vec![add(4, Role::Member)]);
    let skipping = entry(std::slice::from_ref(&next), 1, NOW, vec![remove(4)]);
    assert_eq!(accept(Some(&held), &[skipping], &signers), Err(Error::Rejected));
    let mut decoded = Entry::decode(&next.0).unwrap();
    decoded.previous = [7; 64];
    let key1 = key(1);
    let wrong_previous = (decoded.encode().unwrap(), decoded.sign(&key1.private, &key1.public, &[3; 32]).unwrap());
    assert_eq!(accept(Some(&held), &[wrong_previous], &signers), Err(Error::Rejected));

    // Another conversation, a suite the device does not read, a time that goes back or that
    // lies beyond the clock tolerance.
    let mut elsewhere = Entry::decode(&next.0).unwrap();
    elsewhere.conversation_id = vec![0xd0; 16];
    let elsewhere = (elsewhere.encode().unwrap(), elsewhere.sign(&key1.private, &key1.public, &[3; 32]).unwrap());
    assert_eq!(accept(Some(&held), &[elsewhere], &signers), Err(Error::Rejected));
    let mut suite = Entry::decode(&next.0).unwrap();
    suite.suite = 0xff00;
    let suite = (suite.encode().unwrap(), suite.sign(&key1.private, &key1.public, &[3; 32]).unwrap());
    assert_eq!(accept(Some(&held), &[suite], &signers), Err(Error::Rejected));
    let earlier = entry(&chain, 1, NOW - 1, vec![add(4, Role::Member)]);
    assert_eq!(accept(Some(&held), &[earlier], &signers), Err(Error::Rejected));
    let future = entry(&chain, 1, NOW + 6 * 60 * 1000, vec![add(4, Role::Member)]);
    assert_eq!(accept(Some(&held), &[future], &signers), Err(Error::Rejected));

    // An unknown signer is refused; nothing changed meanwhile.
    let mut unknown = everyone_active();
    unknown.set(1, Standing::Unknown);
    assert_eq!(accept(Some(&held), std::slice::from_ref(&next), &unknown), Err(Error::Rejected));
    assert_eq!(applied(accept(Some(&held), &[next], &signers)).seq, 1);
}

#[test]
fn entries_held_are_compared_and_a_different_one_is_a_fork() {
    let signers = everyone_active();
    let mut chain = founded();
    chain.push(entry(&chain, 1, NOW, vec![add(4, Role::Member)]));
    let held = applied(accept(None, &chain, &signers));

    // The same entries again change nothing.
    assert_eq!(applied(accept(Some(&held), &chain, &signers)), held);
    // Carol signed a different entry at position 1.
    let other = entry(&chain[..1], 3, NOW, vec![remove(2)]);
    assert_eq!(accept(Some(&held), &[other], &signers).unwrap(), Accepted::Fork);

    // What members say they hold.
    let head = held.head();
    assert_eq!(held.observe(1, &head[..16]).unwrap(), Observation::Same);
    assert_eq!(held.observe(0, &held.heads[0][..16]).unwrap(), Observation::Same);
    assert_eq!(held.observe(0, &head[..16]).unwrap(), Observation::Fork);
    assert_eq!(held.observe(2, &[0; 16]).unwrap(), Observation::Behind);
    assert_eq!(held.observe(1, &head[..15]), Err(Error::Input));

    // A forked chain takes no new entry.
    let forked = Membership { forked: true, ..held };
    let next = entry(&chain, 1, NOW, vec![remove(4)]);
    assert_eq!(accept(Some(&forked), &[next], &signers), Err(Error::Rejected));
}

#[test]
fn an_entry_of_a_device_that_left_needs_a_later_administrator() {
    let mut chain = founded();
    chain.push(entry(&chain, 3, NOW, vec![add(4, Role::Member)]));
    // Carol's device has since left her account.
    let mut signers = everyone_active();
    signers.set(3, Standing::Retired);

    // Alone at the end of the chain, Carol's entry is refused: whoever holds that key could
    // otherwise extend the chain.
    assert_eq!(accept(None, &chain, &signers), Err(Error::Rejected));
    // An entry by Bob, a member leaving, does not vouch for it.
    let mut left = chain.clone();
    left.push(entry(&left, 2, NOW, vec![remove(2)]));
    assert_eq!(accept(None, &left, &signers), Err(Error::Rejected));
    // An entry by Alice, an administrator with an active device, does.
    chain.push(entry(&chain, 1, NOW, vec![remove(2)]));
    let state = applied(accept(None, &chain, &signers));
    assert!(state.is_member(&account(4)));
    assert!(!state.is_member(&account(2)));
    // A retired signer of the first entry: with no verified state, only another active device
    // of the founding account covers it. Carol became an administrator in that very entry, so
    // her entry does not.
    let mut founder_left = everyone_active();
    founder_left.set(1, Standing::Retired);
    assert_eq!(accept(None, &chain[..1], &founder_left), Err(Error::Rejected));
    assert_eq!(accept(None, &chain[..2], &founder_left), Err(Error::Rejected));
}

/// A device of the founding account other than the one that founded the conversation.
fn entry_by_second_device(chain: &[(Vec<u8>, Vec<u8>)], signer: u8, second: u8, time: u64, changes: Vec<Change>) -> (Vec<u8>, Vec<u8>) {
    let (encoded, _) = entry(chain, signer, time, changes);
    let decoded = Entry { signer_device_id: device(second), ..Entry::decode(&encoded).unwrap() };
    let key = key(second);
    let signed = decoded.sign(&key.private, &key.public, &[decoded.seq as u8; 32]).unwrap();
    (decoded.encode().unwrap(), signed)
}

#[test]
fn the_founding_account_covers_a_first_entry_of_a_device_that_left() {
    let chain = founded();
    let mut signers = everyone_active();
    signers.set(1, Standing::Retired);
    // Alice's other device, still active, signs the next entry.
    signers.0.insert((account(1), device(9)), (Standing::Active, key(9).public));
    let mut covered = chain.clone();
    covered.push(entry_by_second_device(&covered, 1, 9, NOW, vec![remove(2)]));
    let state = applied(accept(None, &covered, &signers));
    assert_eq!(state.seq, 1);
    assert!(!state.is_member(&account(2)));
}

#[test]
fn an_unverifiable_entry_never_makes_its_own_coverer() {
    // Alice founds with Bob; both hold the verified chain.
    let signers = everyone_active();
    let chain = vec![entry(&[], 1, NOW, vec![add(1, Role::Administrator), add(2, Role::Member)])];
    let held = applied(accept(None, &chain, &signers));

    // Alice's device has since left. A hostile service forges an entry "by" it that makes
    // Mallory (4) an administrator; Mallory then signs the next entry with her active device.
    let mut later = everyone_active();
    later.set(1, Standing::Retired);
    let mut forged = chain.clone();
    forged.push(entry(&forged, 1, NOW, vec![add(4, Role::Administrator)]));
    forged.push(entry(&forged, 4, NOW, vec![remove(2)]));
    assert_eq!(accept(Some(&held), &forged[1..], &later), Err(Error::Rejected));

    // The same, for a device that reads the chain from the start: the forged first entry names
    // Mallory as an administrator, and her entry does not cover it.
    let forged_genesis = vec![entry(&[], 1, NOW, vec![add(1, Role::Administrator), add(4, Role::Administrator), add(2, Role::Member)])];
    let mut extended = forged_genesis.clone();
    extended.push(entry(&extended, 4, NOW, vec![add(3, Role::Member)]));
    assert_eq!(accept(None, &extended, &later), Err(Error::Rejected));

    // Carol, made an administrator by the very entry she would cover, does not cover it either.
    let mut promoted = chain.clone();
    promoted.push(entry(&promoted, 1, NOW, vec![add(3, Role::Administrator)]));
    promoted.push(entry(&promoted, 3, NOW, vec![remove(2)]));
    assert_eq!(accept(Some(&held), &promoted[1..], &later), Err(Error::Rejected));

    // An administrator of the verified state still covers an entry of a device that left:
    // founded() names Carol an administrator from the start.
    let chain = founded();
    let held = applied(accept(None, &chain, &signers));
    let mut covered = chain.clone();
    covered.push(entry(&covered, 1, NOW, vec![add(4, Role::Member)]));
    covered.push(entry(&covered, 3, NOW, vec![remove(2)]));
    let state = applied(accept(Some(&held), &covered[1..], &later));
    assert!(state.is_member(&account(4)));
    assert!(!state.is_member(&account(2)));
}

#[test]
fn signers_whose_lists_are_missing_are_fetched_first() {
    let mut chain = founded();
    chain.push(entry(&chain, 3, NOW, vec![add(4, Role::Member)]));
    let mut signers = everyone_active();
    signers.set(1, Standing::Fetch);
    signers.set(3, Standing::Fetch);
    assert_eq!(accept(None, &chain, &signers).unwrap(), Accepted::Fetch(vec![account(1), account(3)]));
    // Rules are still checked meanwhile.
    let mut broken = chain.clone();
    broken.push(entry(&broken, 2, NOW, vec![add(5, Role::Member)]));
    assert_eq!(accept(None, &broken, &signers), Err(Error::Rejected));
    assert_eq!(accept(None, &[], &signers), Err(Error::Input));
}
