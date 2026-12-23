//! Clients against a simulated service: accounts, the log, policy, sessions and messages.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use ecpqai_core::checkpoint::{self, base64_encode, key_id, Checkpoint};
use ecpqai_core::client::{Action, Client, Maintenance, Notice, Published};
use ecpqai_core::linking::{LinkCode, CODE_LIFETIME};
use ecpqai_core::device::{Delivery, Peer};
use ecpqai_core::devices::DeviceList;
use ecpqai_core::message::{self, Content};
use ecpqai_core::packet::{PAYLOAD_CONTENT_KEY, PAYLOAD_NONE};
use ecpqai_core::policy::{self, LogKey, Policy, Signed, Witness, WITNESS_ED25519};
use ecpqai_core::store::{Random, Store};
use ecpqai_core::transparency::{self as kt, AccountProof, Ancestor, Hash, MapProof};
use ecpqai_core::{root, signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;
const ORIGIN: &str = "keys.example/v1";
const CONVERSATION: [u8; 16] = [0xc0; 16];
const STORAGE_KEY: [u8; 32] = [7; 32];

fn random(seed: u64) -> Random {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    Box::new(move |out: &mut [u8]| {
        for byte in out.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 32) as u8;
        }
    })
}

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("ecpqai-client-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Root keys and policy. Signing with SLH-DSA is slow, so the policies are made once.

struct Authority {
    roots: Vec<Vec<u8>>,
    log: signature::PrivateKey,
    log_public_key: Vec<u8>,
    policy: Vec<u8>,
    retired: Vec<u8>,
    newer_version: Vec<u8>,
}

fn witness_seed(index: u8) -> [u8; 32] {
    [0x70 + index; 32]
}

fn authority() -> &'static Authority {
    static AUTHORITY: OnceLock<Authority> = OnceLock::new();
    AUTHORITY.get_or_init(|| {
        let keys: Vec<root::PrivateKey> = (1..=5u8).map(|tag| root::PrivateKey { hybrid: signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) }, slh_dsa: Zeroizing::new([tag ^ 0x33; 96]) }).collect();
        let roots: Vec<Vec<u8>> = keys.iter().map(|key| root::public_key(key).unwrap()).collect();
        let log = signature::PrivateKey { ed25519: Zeroizing::new([8; 32]), ml_dsa: Zeroizing::new([9; 32]) };
        let log_public_key = signature::public_key(&log).unwrap();
        let sign = |policy: &Policy| {
            let encoded = policy.encode().unwrap();
            let signatures = [0usize, 1, 2].iter().map(|index| (*index as u8, root::sign(&keys[*index], &roots[*index], policy::PURPOSE, &encoded, &[9; 32]).unwrap())).collect();
            Signed { policy: encoded, signatures }.encode().unwrap()
        };
        let current = Policy {
            serial: 1,
            issued: NOW - DAY,
            expires: NOW + 80 * DAY,
            write_suites: vec![1],
            read_suites: vec![1],
            min_protocol_version: 1,
            deep_step_days: 0,
            log_keys: vec![LogKey { origin: ORIGIN.as_bytes().to_vec(), key: log_public_key.clone(), not_before: NOW - DAY, not_after: NOW + 80 * DAY }],
            witnesses: (0..3u8).map(|index| Witness { name: format!("w{index}.example").into_bytes(), operator: index, signature_type: WITNESS_ED25519, key: enigm_crypto_native::ed25519_public_key(&witness_seed(index)).unwrap().to_vec() }).collect(),
            witness_quorum: 2,
            witness_quorum_pq: 0,
        witness_quorum_both: 0,
        };
        // A later policy that retires the only suite for writing.
        let retired = Policy { serial: 2, write_suites: vec![2], read_suites: vec![1, 2], ..current.clone() };
        // A policy that requires a later version of the protocol than this build speaks.
        let newer_version = Policy { serial: 3, min_protocol_version: 2, ..current.clone() };
        Authority { policy: sign(&current), retired: sign(&retired), newer_version: sign(&newer_version), roots, log, log_public_key }
    })
}

// The log.

fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn tree_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        1 => leaves[0],
        n => kt::node_hash(&tree_root(&leaves[..split(n)]), &tree_root(&leaves[split(n)..])),
    }
}

fn inclusion(index: usize, leaves: &[Hash]) -> Vec<Hash> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    let (mut proof, other) = if index < k { (inclusion(index, &leaves[..k]), tree_root(&leaves[k..])) } else { (inclusion(index - k, &leaves[k..]), tree_root(&leaves[..k])) };
    proof.push(other);
    proof
}

fn consistency(m: usize, leaves: &[Hash], whole: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        return if whole { Vec::new() } else { vec![tree_root(leaves)] };
    }
    let k = split(n);
    let (mut proof, other) = if m <= k { (consistency(m, &leaves[..k], whole), tree_root(&leaves[k..])) } else { (consistency(m - k, &leaves[k..], false), tree_root(&leaves[..k])) };
    proof.push(other);
    proof
}

fn map_root(entries: &[(Hash, Hash)]) -> Hash {
    if entries.is_empty() {
        return kt::map_empty();
    }
    let middle = entries.len() / 2;
    kt::map_node(&entries[middle].0, &entries[middle].1, &map_root(&entries[..middle]), &map_root(&entries[middle + 1..]))
}

fn map_proof(entries: &[(Hash, Hash)], key: &Hash) -> MapProof {
    let middle = entries.len() / 2;
    let (left, right) = (&entries[..middle], &entries[middle + 1..]);
    if &entries[middle].0 == key {
        return MapProof { value: entries[middle].1, left: map_root(left), right: map_root(right), ancestors: Vec::new() };
    }
    let goes_right = key > &entries[middle].0;
    let mut proof = map_proof(if goes_right { right } else { left }, key);
    proof.ancestors.push(Ancestor { key: entries[middle].0, value: entries[middle].1, sibling: map_root(if goes_right { left } else { right }), right: goes_right });
    proof
}

#[derive(Default)]
struct Log {
    leaves: Vec<Hash>,
    map: BTreeMap<Hash, Hash>,
    last_event: Hash,
}

impl Log {
    fn entries(&self) -> Vec<(Hash, Hash)> {
        self.map.iter().map(|(key, value)| (*key, *value)).collect()
    }

    /// Records where an account's device list stands.
    fn record(&mut self, list: &DeviceList) {
        let tag = kt::account_tag(&list.account_id);
        self.map.insert(tag, kt::value(list.era, list.seq, &list.head, &list.genesis));
        self.last_event = kt::event(&tag, list.era, list.seq, &list.head);
        self.leaves.push(kt::leaf_hash(&kt::leaf(&self.last_event, &map_root(&self.entries()))));
    }

    /// A checkpoint for the current tree, signed by the log and cosigned by two witnesses.
    fn note(&self, now: u64) -> Vec<u8> {
        let authority = authority();
        let checkpoint = Checkpoint { origin: ORIGIN.to_string(), size: self.leaves.len() as u64, root: tree_root(&self.leaves) };
        let mut bytes = key_id(ORIGIN, checkpoint::LOG_SIGNATURE_TYPE, &authority.log_public_key).to_be_bytes().to_vec();
        bytes.extend_from_slice(&signature::sign(&authority.log, &authority.log_public_key, checkpoint::PURPOSE, checkpoint.text().as_bytes(), &[6; 32]).unwrap());
        let mut note = format!("{}\n\u{2014} {ORIGIN} {}\n", checkpoint.text(), base64_encode(&bytes));
        let seconds = now / 1000 - 30;
        for index in 0..2u8 {
            let name = format!("w{index}.example");
            let seed = witness_seed(index);
            let mut bytes = key_id(&name, &[WITNESS_ED25519], &enigm_crypto_native::ed25519_public_key(&seed).unwrap()).to_be_bytes().to_vec();
            bytes.extend_from_slice(&seconds.to_be_bytes());
            bytes.extend_from_slice(&enigm_crypto_native::ed25519_sign(&seed, &checkpoint::cosigned_text(seconds, &checkpoint)).unwrap());
            note.push_str(&format!("\u{2014} {name} {}\n", base64_encode(&bytes)));
        }
        note.into_bytes()
    }

    fn consistency_from(&self, size: usize) -> Vec<Hash> {
        if size == 0 {
            Vec::new()
        } else {
            consistency(size, &self.leaves, true)
        }
    }

    fn proof(&self, account_id: &[u8]) -> AccountProof {
        let entries = self.entries();
        AccountProof { last_event: self.last_event, map_root: map_root(&entries), inclusion: inclusion(self.leaves.len() - 1, &self.leaves), map: map_proof(&entries, &kt::account_tag(account_id)) }
    }
}

// A user's device with what the service stores for it.

struct User {
    client: Client,
    account_id: Vec<u8>,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    setup_key: Published,
    receive_key: Published,
    store_file: PathBuf,
    held_checkpoint: usize,
}

impl User {
    fn peer(&self) -> Peer {
        self.client.peer()
    }

    fn list(&self) -> DeviceList {
        self.client.device_list(&self.account_id).unwrap().unwrap()
    }

    fn published(&mut self, maintenance: Maintenance) {
        if let Some(key) = maintenance.setup_key {
            self.setup_key = key;
        }
        if let Some(key) = maintenance.receive_key {
            self.receive_key = key;
        }
    }

    /// Takes the policy and the newest checkpoint.
    fn sync(&mut self, log: &Log, now: u64) {
        if self.client.policy().unwrap().is_none() {
            self.client.accept_policy(&authority().policy, &authority().roots, now).unwrap();
        }
        self.client.accept_checkpoint(&log.note(now), &log.consistency_from(self.held_checkpoint), now).unwrap();
        self.held_checkpoint = log.leaves.len();
    }

    /// Learns another account: its list with a proof, and the keys of its device.
    fn learn(&mut self, other: &User, log: &Log, now: u64) {
        self.client.accept_list(&other.account_id, &other.entries, Some(&log.proof(&other.account_id))).unwrap();
        self.client.accept_keys(&other.peer(), Some((&other.setup_key.encoded, &other.setup_key.signature)), Some((&other.receive_key.encoded, &other.receive_key.signature)), now).unwrap();
    }
}

fn user(directory: &Directory, tag: u8, log: &mut Log) -> User {
    let account_id = vec![tag; 16];
    let store_file = directory.0.join(format!("{tag}.db"));
    let store = Store::open(&store_file, &STORAGE_KEY, 0, random(u64::from(tag) * 1000)).unwrap();
    let (client, entry, maintenance) = Client::create(store, &account_id, random(u64::from(tag) * 1000 + 1), NOW, 0, [0; 64]).unwrap();
    let mut user = User { client, account_id, entries: vec![(entry.encoded, entry.signature)], setup_key: maintenance.setup_key.clone().unwrap(), receive_key: maintenance.receive_key.clone().unwrap(), store_file, held_checkpoint: 0 };
    log.record(&user.list());
    user.sync(log, NOW);
    user
}

fn text(body: &[u8]) -> Content {
    Content { content_type: 1, sent_at: NOW, body: body.to_vec() }
}

fn message_id(object: &[u8]) -> [u8; 16] {
    object[3 + 4 + 16..3 + 4 + 32].try_into().unwrap()
}

/// Both users know each other and Alice has a session to Bob.
fn connected(directory: &Directory) -> (User, User, Log) {
    let mut log = Log::default();
    let mut alice = user(directory, 1, &mut log);
    let mut bob = user(directory, 2, &mut log);
    alice.sync(&log, NOW);
    bob.sync(&log, NOW);
    alice.learn(&bob, &log, NOW);
    bob.learn(&alice, &log, NOW);
    alice.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
    (alice, bob, log)
}

fn deliver(to: &mut User, from: &User, sent: &ecpqai_core::device::Outgoing, now: u64) -> Result<ecpqai_core::client::Inbound, Error> {
    let packet = &sent.packets.iter().find(|(peer, _)| peer == &to.peer()).expect("a packet for the device").1;
    to.client.receive(&Delivery { from: &from.peer(), conversation_id: &CONVERSATION, message_id: &message_id(&sent.object.bytes), content_hash: &sent.object.content_hash, packet }, true, now)
}

fn read(user: &mut User, from: &User, sent: &ecpqai_core::device::Outgoing) -> Vec<u8> {
    user.client.device().read(&sent.object.bytes, &CONVERSATION, &message_id(&sent.object.bytes), &from.peer()).unwrap().body
}

#[test]
fn two_accounts_exchange_messages() {
    let directory = Directory::new("exchange");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone(), alice.account_id.clone()];

    let sent = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"hello bob"), NOW).unwrap();
    assert_eq!((sent.packets.len(), sent.missing.len()), (1, 0));
    let inbound = deliver(&mut bob, &alice, &sent, NOW).unwrap();
    // The first packet carries the setup and a state section; everything agrees.
    assert!(inbound.incoming.content_key.state.is_some());
    assert_eq!(inbound.actions, Vec::<Action>::new());
    assert_eq!(read(&mut bob, &alice, &sent), b"hello bob");
    alice.client.device().accepted(&bob.peer(), 0).unwrap();

    // The next packet says nothing new and is the small one.
    let second = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"again"), NOW).unwrap();
    assert_eq!(second.packets[0].1.len(), 79);
    assert_eq!(deliver(&mut bob, &alice, &second, NOW).unwrap().actions, Vec::<Action>::new());

    // Bob answers on a session of his own.
    bob.client.prepare_session(&alice.peer(), b"", NOW).unwrap();
    let reply = bob.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"hello alice"), NOW).unwrap();
    deliver(&mut alice, &bob, &reply, NOW).unwrap();
    assert_eq!(read(&mut alice, &bob, &reply), b"hello alice");
}

#[test]
fn nothing_is_sent_to_a_device_the_log_has_not_confirmed() {
    let directory = Directory::new("unconfirmed");
    let mut log = Log::default();
    let mut alice = user(&directory, 1, &mut log);
    let bob = user(&directory, 2, &mut log);
    alice.sync(&log, NOW);
    let accounts = [bob.account_id.clone()];

    // An account never seen: no list, nothing to send to.
    assert_eq!(alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"x"), NOW).err(), Some(Error::State));
    // The list verifies by its signatures, but without a proof its devices are not used.
    alice.client.accept_list(&bob.account_id, &bob.entries, None).unwrap();
    assert!(alice.client.recipients(&accounts).unwrap().is_empty());
    // A proof for another state of the account is refused.
    let mut other_log = Log::default();
    other_log.record(&alice.list());
    assert!(alice.client.accept_list(&bob.account_id, &[], Some(&other_log.proof(&alice.account_id))).is_err());
    assert!(alice.client.recipients(&accounts).unwrap().is_empty());
    alice.client.accept_list(&bob.account_id, &[], Some(&log.proof(&bob.account_id))).unwrap();
    assert_eq!(alice.client.recipients(&accounts).unwrap(), vec![bob.peer()]);
}

#[test]
fn the_policy_gates_sessions_and_writing() {
    let directory = Directory::new("policy");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone()];
    let sent = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"before"), NOW).unwrap();
    deliver(&mut bob, &alice, &sent, NOW).unwrap();

    // Long after the policy expired, no new session is created.
    assert_eq!(bob.client.prepare_session(&alice.peer(), b"", NOW + 200 * DAY).err(), Some(Error::State));
    // A policy with a lower serial does not replace the one held.
    alice.client.accept_policy(&authority().retired, &authority().roots, NOW).unwrap();
    assert_eq!(alice.client.accept_policy(&authority().policy, &authority().roots, NOW).err(), Some(Error::Rejected));
    // The suite was retired for writing: this client has nothing left to write with.
    assert_eq!(alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"after"), NOW).err(), Some(Error::State));
    assert_eq!(alice.client.prepare_session(&bob.peer(), b"", NOW).err(), Some(Error::State));
    // What was received under it can still be read.
    assert_eq!(read(&mut bob, &alice, &sent), b"before");
}

#[test]
fn a_second_device_is_added_used_and_removed() {
    let directory = Directory::new("second-device");
    let (mut alice, mut bob, mut log) = connected(&directory);
    let accounts = [bob.account_id.clone(), alice.account_id.clone()];

    // Bob's tablet registers as pending, and Bob's phone adds it.
    let store = Store::open(&directory.0.join("tablet.db"), &STORAGE_KEY, 0, random(5000)).unwrap();
    let (mut tablet, identity, maintenance) = Client::join(store, &bob.account_id, random(5001), NOW).unwrap();
    let added = bob.client.add_device(tablet.peer().device_id, &identity, NOW).unwrap();
    bob.entries.push((added.encoded, added.signature));
    log.record(&bob.list());
    tablet.accept_list(&bob.account_id, &bob.entries, None).unwrap();

    // Alice sees the entry but does not send to the tablet until the log confirms it.
    alice.client.accept_list(&bob.account_id, &bob.entries[1..], None).unwrap();
    assert_eq!(alice.client.recipients(&accounts).unwrap().len(), 1);
    alice.sync(&log, NOW);
    let change = alice.client.accept_list(&bob.account_id, &[], Some(&log.proof(&bob.account_id))).unwrap();
    assert!(change.added.is_empty());
    assert_eq!(alice.client.recipients(&accounts).unwrap().len(), 2);

    let (setup_key, receive_key) = (maintenance.setup_key.unwrap(), maintenance.receive_key.unwrap());
    alice.client.accept_keys(&tablet.peer(), Some((&setup_key.encoded, &setup_key.signature)), Some((&receive_key.encoded, &receive_key.signature)), NOW).unwrap();
    alice.client.prepare_session(&tablet.peer(), b"", NOW).unwrap();
    let sent = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"to both"), NOW).unwrap();
    assert_eq!(sent.packets.len(), 2);

    // The tablet needs Alice's list to accept her setup.
    tablet.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
    tablet.accept_list(&alice.account_id, &alice.entries, None).unwrap();
    tablet.accept_keys(&alice.peer(), None, Some((&alice.receive_key.encoded, &alice.receive_key.signature)), NOW).unwrap();
    let packet = &sent.packets.iter().find(|(peer, _)| peer == &tablet.peer()).unwrap().1;
    let id = message_id(&sent.object.bytes);
    let inbound = tablet.receive(&Delivery { from: &alice.peer(), conversation_id: &CONVERSATION, message_id: &id, content_hash: &sent.object.content_hash, packet }, true, NOW).unwrap();
    assert_eq!(inbound.actions, Vec::<Action>::new());
    assert_eq!(tablet.device().read(&sent.object.bytes, &CONVERSATION, &id, &alice.peer()).unwrap().body, b"to both");
    // The tablet had no history key yet, so it kept the content key. Once the phone has
    // handed the key over, it makes the capsule, and the phone can open it.
    assert!(inbound.incoming.capsule.is_none());
    let transfer = bob.client.device().history().unwrap().device_transfer().unwrap();
    tablet.device().set_history(&ecpqai_core::history::Keyring::from_device_transfer(&bob.account_id, &transfer).unwrap()).unwrap();
    let capsule = tablet.device().late_capsule(&CONVERSATION, &id, &alice.peer()).unwrap().unwrap();
    assert_eq!(bob.client.device().read_history(&sent.object.bytes, &capsule, &CONVERSATION, &id, &alice.peer()).unwrap().body, b"to both");

    // The tablet is removed: Alice stops sending to it, and listening to it.
    let removed = bob.client.remove_device(tablet.peer().device_id, NOW).unwrap();
    let retried = bob.client.remove_device(tablet.peer().device_id, NOW + 1).unwrap();
    assert_eq!((&retried.encoded, &retried.signature), (&removed.encoded, &removed.signature));
    bob.entries.push((removed.encoded, removed.signature));
    let change = alice.client.accept_list(&bob.account_id, &bob.entries[2..], None).unwrap();
    assert_eq!(change.removed, vec![tablet.peer().device_id]);
    assert_eq!(alice.client.recipients(&accounts).unwrap(), vec![bob.peer()]);
    assert!(!alice.client.device().has_session(&tablet.peer()).unwrap());
    // Its published keys are no longer accepted either.
    assert!(alice.client.accept_keys(&tablet.peer(), Some((&setup_key.encoded, &setup_key.signature)), None, NOW).is_err());
}

#[test]
fn nothing_a_removed_device_sends_is_accepted() {
    let directory = Directory::new("removed-sends");
    let (mut alice, mut bob, mut log) = connected(&directory);
    let store = Store::open(&directory.0.join("tablet.db"), &STORAGE_KEY, 0, random(5000)).unwrap();
    let (mut tablet, identity, _) = Client::join(store, &bob.account_id, random(5001), NOW).unwrap();
    let from = tablet.peer();
    let added = bob.client.add_device(from.device_id, &identity, NOW).unwrap();
    bob.entries.push((added.encoded, added.signature));
    log.record(&bob.list());
    alice.sync(&log, NOW);
    alice.client.accept_list(&bob.account_id, &bob.entries[1..], Some(&log.proof(&bob.account_id))).unwrap();

    // The tablet writes to Alice while it is on the list.
    tablet.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
    tablet.accept_checkpoint(&log.note(NOW), &log.consistency_from(0), NOW).unwrap();
    tablet.accept_list(&bob.account_id, &bob.entries, None).unwrap();
    tablet.accept_list(&alice.account_id, &alice.entries, Some(&log.proof(&alice.account_id))).unwrap();
    tablet.accept_keys(&alice.peer(), Some((&alice.setup_key.encoded, &alice.setup_key.signature)), Some((&alice.receive_key.encoded, &alice.receive_key.signature)), NOW).unwrap();
    tablet.prepare_session(&alice.peer(), b"", NOW).unwrap();
    let accounts = [alice.account_id.clone()];
    let first = tablet.send(&CONVERSATION, &accounts, message::KEPT, &text(b"first"), NOW).unwrap();
    let id = message_id(&first.object.bytes);
    alice.client.receive(&Delivery { from: &from, conversation_id: &CONVERSATION, message_id: &id, content_hash: &first.object.content_hash, packet: &first.packets[0].1 }, true, NOW).unwrap();

    let removed = bob.client.remove_device(from.device_id, NOW).unwrap();
    alice.client.accept_list(&bob.account_id, &[(removed.encoded, removed.signature)], None).unwrap();

    // The tablet still has its session, but Alice listens to it no more, whatever the packet is.
    let second = tablet.send(&CONVERSATION, &accounts, message::KEPT, &text(b"second"), NOW).unwrap();
    let (id, hash, packet) = (message_id(&second.object.bytes), &second.object.content_hash, &second.packets[0].1);
    assert_eq!(alice.client.receive(&Delivery { from: &from, conversation_id: &CONVERSATION, message_id: &id, content_hash: hash, packet }, true, NOW).err(), Some(Error::Rejected));
    assert_eq!(alice.client.receive_deleted(&from, hash, packet, true, NOW).err(), Some(Error::Rejected));
    let (detached, _) = tablet.device().send_detached(&alice.peer(), PAYLOAD_NONE, &[], None).unwrap();
    assert_eq!(alice.client.receive_detached(&from, &detached, NOW).err(), Some(Error::Rejected));
}

#[test]
fn a_packet_without_a_message_carries_only_its_own_payloads() {
    let directory = Directory::new("detached-payloads");
    let (mut alice, mut bob, _log) = connected(&directory);
    let mut detached = |payload_type: u8, data: &[u8]| {
        let (packet, _) = alice.client.device().send_detached(&bob.peer(), payload_type, data, None).unwrap();
        bob.client.receive_detached(&alice.peer(), &packet, NOW).map(|(notice, _)| notice)
    };
    assert_eq!(detached(PAYLOAD_NONE, &[]), Ok(Notice::Nothing));
    // The key of a message, a type that does not exist, and an empty payload that is not empty.
    assert_eq!(detached(PAYLOAD_CONTENT_KEY, &[0; 33]), Err(Error::Rejected));
    assert_eq!(detached(4, &[]), Err(Error::Rejected));
    assert_eq!(detached(PAYLOAD_NONE, &[0]), Err(Error::Rejected));
    // What was refused has not disturbed the session.
    assert_eq!(detached(PAYLOAD_NONE, &[]), Ok(Notice::Nothing));
}

/// Bob's device signed two different second entries: one is what Bob holds, the other is what
/// the service (and a lying log) shows Alice. Alice then writes to Bob; her setup says which
/// list of Bob's account she sees. Returns both users, the log and her message.
fn split_view(directory: &Directory) -> (User, User, Log, ecpqai_core::device::Outgoing) {
    let mut log = Log::default();
    let mut alice = user(directory, 1, &mut log);
    let bob = user(directory, 2, &mut log);

    // Bob's device signs two different second entries. One is what Bob holds; the other is
    // what the service shows Alice. Made from a copy of Bob's store taken before.
    let (file, account_id, device_id) = (bob.store_file.clone(), bob.account_id.clone(), bob.peer().device_id);
    let copy = directory.0.join("bob-copy.db");
    let (entries, setup_key, receive_key, held) = (bob.entries.clone(), bob.setup_key.clone(), bob.receive_key.clone(), bob.held_checkpoint);
    drop(bob);
    std::fs::copy(&file, &copy).unwrap();
    let reopen = |path: &PathBuf, seed: u64| Client::open(Store::open(path, &STORAGE_KEY, 0, random(seed)).unwrap(), &account_id, &device_id, random(seed + 1)).unwrap();
    let mut bob = User { client: reopen(&file, 7000), account_id: account_id.clone(), entries: entries.clone(), setup_key, receive_key, store_file: file.clone(), held_checkpoint: held };
    let mut shadow = reopen(&copy, 8000);
    let real = bob.client.add_device([0x21; 16], &signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([0x21; 32]), ml_dsa: Zeroizing::new([0x22; 32]) }).unwrap(), NOW).unwrap();
    let shown = shadow.add_device([0x31; 16], &signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([0x31; 32]), ml_dsa: Zeroizing::new([0x32; 32]) }).unwrap(), NOW).unwrap();
    bob.entries.push((real.encoded.clone(), real.signature.clone()));
    let mut shown_entries = entries.clone();
    shown_entries.push((shown.encoded, shown.signature));

    // The log, also lying, records the list Alice is shown.
    let shown_list = shadow.device_list(&account_id).unwrap().unwrap();
    log.record(&shown_list);
    alice.sync(&log, NOW);
    alice.client.accept_list(&account_id, &shown_entries, Some(&log.proof(&account_id))).unwrap();
    alice.client.accept_keys(&bob.peer(), Some((&bob.setup_key.encoded, &bob.setup_key.signature)), Some((&bob.receive_key.encoded, &bob.receive_key.signature)), NOW).unwrap();
    bob.client.accept_list(&alice.account_id, &alice.entries, None).unwrap();
    bob.client.accept_keys(&alice.peer(), Some((&alice.setup_key.encoded, &alice.setup_key.signature)), Some((&alice.receive_key.encoded, &alice.receive_key.signature)), NOW).unwrap();

    // Alice writes to Bob. Her setup says which list of Bob's account she sees.
    alice.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
    let sent = alice.client.send(&CONVERSATION, std::slice::from_ref(&account_id), message::KEPT, &text(b"hi"), NOW).unwrap();
    (alice, bob, log, sent)
}

#[test]
fn a_different_list_shown_to_a_contact_is_detected() {
    let directory = Directory::new("split-view");
    let (mut alice, mut bob, log, sent) = split_view(&directory);
    let account_id = bob.account_id.clone();
    let inbound = deliver(&mut bob, &alice, &sent, NOW).unwrap();
    assert!(inbound.actions.iter().any(|action| matches!(action, Action::Alert(_))));
    // Bob's device stops sending until the user has dealt with it.
    assert!(bob.client.alerted().unwrap().is_some());
    assert_eq!(bob.client.prepare_session(&alice.peer(), b"", NOW).err(), Some(Error::State));
    bob.client.clear_alert().unwrap();
    assert!(bob.client.prepare_session(&alice.peer(), b"", NOW).is_ok());

    // And Alice, shown the real entry for a position she already holds, sees the fork.
    assert_eq!(alice.client.accept_list(&account_id, &bob.entries[1..], None).err(), Some(Error::Rejected));
    assert!(alice.client.alerted().unwrap().is_some());

    // Bob's own daily check against the log fails too: the log holds another list.
    bob.sync(&log, NOW);
    assert_eq!(bob.client.check_own_account(&log.proof(&account_id)).err(), Some(Error::Rejected));
}

#[test]
fn keys_are_renewed_and_sessions_step() {
    let directory = Directory::new("renewal");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone()];
    let first = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"1"), NOW).unwrap();
    deliver(&mut bob, &alice, &first, NOW).unwrap();
    alice.client.device().accepted(&bob.peer(), 0).unwrap();

    // Nothing is due the next day.
    let maintenance = bob.client.maintenance(NOW + DAY, true).unwrap();
    assert!(maintenance.receive_key.is_none() && maintenance.setup_key.is_none());
    // After a week Bob publishes a new receive key; the setup key lasts longer.
    let later = NOW + 8 * DAY;
    let maintenance = bob.client.maintenance(later, true).unwrap();
    assert!(maintenance.receive_key.is_some() && maintenance.setup_key.is_none());
    bob.published(maintenance);
    alice.client.accept_keys(&bob.peer(), None, Some((&bob.receive_key.encoded, &bob.receive_key.signature)), later).unwrap();

    let second = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"2"), later).unwrap();
    // The packet carries a step and a state section.
    assert_eq!(second.packets[0].1.len(), 79 + 1637 + 56);
    let inbound = deliver(&mut bob, &alice, &second, later).unwrap();
    assert!(inbound.incoming.content_key.state.is_some());
    assert_eq!(read(&mut bob, &alice, &second), b"2");

    // Alice has a new receive key as well, and tells Bob in her next state section.
    let maintenance = alice.client.maintenance(later, true).unwrap();
    alice.published(maintenance);
    alice.client.device().accepted(&bob.peer(), 1).unwrap();
    let third = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"3"), later).unwrap();
    assert_eq!(third.packets[0].1.len(), 79 + 56);
    let inbound = deliver(&mut bob, &alice, &third, later).unwrap();
    assert_eq!(inbound.actions, vec![Action::FetchKeys(alice.peer())]);

    // Once expired and with the queue emptied, the old private key is gone.
    let much_later = NOW + 40 * DAY;
    let maintenance = bob.client.maintenance(much_later, true).unwrap();
    assert!(maintenance.receive_key.is_some() && maintenance.setup_key.is_some());
}

// An already full unknown-sender window must not stall a second device of the same account.
fn receive_from_enrolled_tablet(directory: &Directory, bob: &mut User) {
    let store = Store::open(&directory.0.join("tablet.db"), &STORAGE_KEY, 0, random(5000)).unwrap();
    let (mut tablet, identity, _) = Client::join(store, &bob.account_id, random(5001), NOW).unwrap();
    let added = bob.client.add_device(tablet.peer().device_id, &identity, NOW).unwrap();
    bob.entries.push((added.encoded, added.signature));
    tablet.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
    tablet.accept_list(&bob.account_id, &bob.entries, None).unwrap();
    tablet.accept_keys(&bob.peer(), Some((&bob.setup_key.encoded, &bob.setup_key.signature)), Some((&bob.receive_key.encoded, &bob.receive_key.signature)), NOW).unwrap();
    for attempt in 0..=20 {
        tablet.prepare_session(&bob.peer(), b"", NOW).unwrap();
        let sent = tablet.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"sync"), NOW).unwrap();
        let delivery = Delivery { from: &tablet.peer(), conversation_id: &CONVERSATION, message_id: &message_id(&sent.object.bytes), content_hash: &sent.object.content_hash, packet: &sent.packets[0].1 };
        let result = bob.client.receive(&delivery, false, NOW).map(|_| ());
        if attempt < 20 {
            result.unwrap();
        } else {
            assert_eq!(result, Err(Error::Waiting));
        }
    }
}

#[test]
fn setups_from_unknown_accounts_are_limited() {
    let directory = Directory::new("unknown");
    let mut log = Log::default();
    let mut bob = user(&directory, 2, &mut log);
    let mut results = Vec::new();
    for tag in 100..122u8 {
        let mut stranger = user(&directory, tag, &mut log);
        // The stranger knows Bob; Bob has only the stranger's list, to verify the setup.
        stranger.sync(&log, NOW);
        stranger.learn(&bob, &log, NOW);
        bob.client.accept_list(&stranger.account_id, &stranger.entries, None).unwrap();
        stranger.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
        let sent = stranger.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"hi"), NOW).unwrap();
        let delivery = Delivery { from: &stranger.peer(), conversation_id: &CONVERSATION, message_id: &message_id(&sent.object.bytes), content_hash: &sent.object.content_hash, packet: &sent.packets[0].1 };
        results.push(bob.client.receive(&delivery, false, NOW).map(|_| ()));
        if tag == 121 {
            // Neither an application hint nor another delivery route grants an exemption.
            assert!(matches!(bob.client.receive(&delivery, true, NOW), Err(Error::Waiting)));
            assert!(matches!(bob.client.receive_detached(delivery.from, delivery.packet, NOW), Err(Error::Waiting)));
            assert!(matches!(bob.client.receive_deleted(delivery.from, delivery.content_hash, delivery.packet, true, NOW), Err(Error::Waiting)));
            // A claimed account id alone cannot use the capacity for enrolled devices.
            let unlisted = Peer { account_id: bob.account_id.clone(), device_id: [0x77; 16] };
            assert!(matches!(bob.client.receive_detached(&unlisted, delivery.packet, NOW), Err(Error::Waiting)));
            receive_from_enrolled_tablet(&directory, &mut bob);
            assert!(matches!(bob.client.receive(&delivery, true, NOW), Err(Error::Waiting)));
            // An hour later there is room again.
            assert!(bob.client.receive(&delivery, false, NOW + 61 * 60 * 1000).is_ok());
        }
    }
    assert!(results[..20].iter().all(|result| result.is_ok()));
    assert!(results[20..].iter().all(|result| result == &Err(Error::Waiting)));
}

#[test]
fn a_restored_client_replaces_its_sessions() {
    let directory = Directory::new("restore");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone()];
    let first = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"1"), NOW).unwrap();
    deliver(&mut bob, &alice, &first, NOW).unwrap();

    let (file, account_id, device_id) = (alice.store_file.clone(), alice.account_id.clone(), alice.peer().device_id);
    let copy = directory.0.join("alice-copy.db");
    let generation = first.generation;
    drop(alice);
    std::fs::copy(&file, &copy).unwrap();
    let mut live = Client::open(Store::open(&file, &STORAGE_KEY, generation, random(9000)).unwrap(), &account_id, &device_id, random(9001)).unwrap();
    let known = live.send(&CONVERSATION, &accounts, message::KEPT, &text(b"2"), NOW).unwrap().generation;

    let mut restored = Client::open(Store::open(&copy, &STORAGE_KEY, known, random(9100)).unwrap(), &account_id, &device_id, random(9101)).unwrap();
    assert_eq!(restored.send(&CONVERSATION, &accounts, message::KEPT, &text(b"3"), NOW).err(), Some(Error::State));
    assert_eq!(restored.recover_from_restore().unwrap(), vec![bob.peer()]);
    // A new session, and the message goes through it.
    restored.prepare_session(&bob.peer(), b"", NOW).unwrap();
    let third = restored.send(&CONVERSATION, &accounts, message::KEPT, &text(b"3"), NOW).unwrap();
    let packet = &third.packets[0].1;
    let id = message_id(&third.object.bytes);
    let from = Peer { account_id: account_id.clone(), device_id };
    bob.client.receive(&Delivery { from: &from, conversation_id: &CONVERSATION, message_id: &id, content_hash: &third.object.content_hash, packet }, true, NOW).unwrap();
    assert_eq!(bob.client.device().read(&third.object.bytes, &CONVERSATION, &id, &from).unwrap().body, b"3");
}

#[test]
fn a_device_is_linked_and_follows_a_history_rotation() {
    let directory = Directory::new("linking");
    let mut log = Log::default();
    let mut phone = user(&directory, 2, &mut log);
    let account = phone.account_id.clone();

    // The tablet registers as pending and shows a code.
    let store = Store::open(&directory.0.join("tablet.db"), &STORAGE_KEY, 0, random(5000)).unwrap();
    let (mut tablet, tablet_identity, maintenance) = Client::join(store, &account, random(5001), NOW).unwrap();
    tablet.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
    let tablet_setup_key = maintenance.setup_key.unwrap();
    let shown = tablet.link_code(NOW).unwrap();

    // The phone scans it, checks the pending registration and makes the offer.
    let code = LinkCode::decode(&shown, NOW).unwrap();
    let (offer, offer_transcript) = phone.client.link_offer(&code, &tablet_identity, (&tablet_setup_key.encoded, &tablet_setup_key.signature), NOW).unwrap();
    // A registration with another identity than the one scanned is refused.
    let other_identity = signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([3; 32]), ml_dsa: Zeroizing::new([4; 32]) }).unwrap();
    assert_eq!(phone.client.link_offer(&code, &other_identity, (&tablet_setup_key.encoded, &tablet_setup_key.signature), NOW).err(), Some(Error::Rejected));

    // The tablet accepts with the secret it showed; both show the same digits.
    // An offer from someone who did not see the code: made with another secret.
    let guess = LinkCode { account_id: account.clone(), device_id: tablet.peer().device_id, identity_key_id: code.identity_key_id, secret: Zeroizing::new([0x11; 32]), expires: code.expires };
    let store = Store::open(&directory.0.join("intruder.db"), &STORAGE_KEY, 0, random(6000)).unwrap();
    let (mut intruder, intruder_entry, intruder_keys) = Client::create(store, &account, random(6001), NOW, 0, [0; 64]).unwrap();
    intruder.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
    let (forged, _) = intruder.link_offer(&guess, &tablet_identity, (&tablet_setup_key.encoded, &tablet_setup_key.signature), NOW).unwrap();
    let intruder_setup_key = intruder_keys.setup_key.unwrap();
    let intruder_list = [(intruder_entry.encoded, intruder_entry.signature)];
    assert!(tablet.link_accept(&intruder.peer(), &forged, &intruder_list, (&intruder_setup_key.encoded, &intruder_setup_key.signature), NOW).is_err());
    // After the code has expired nothing is accepted.
    assert_eq!(tablet.link_accept(&phone.peer(), &offer, &phone.entries, (&phone.setup_key.encoded, &phone.setup_key.signature), NOW + CODE_LIFETIME + 1).err(), Some(Error::State));
    let (answer, tablet_digits) = tablet.link_accept(&phone.peer(), &offer, &phone.entries, (&phone.setup_key.encoded, &phone.setup_key.signature), NOW).unwrap();
    // The code is used up.
    assert_eq!(tablet.link_accept(&phone.peer(), &offer, &phone.entries, (&phone.setup_key.encoded, &phone.setup_key.signature), NOW).err(), Some(Error::State));
    let phone_digits = phone.client.link_digits(&tablet.peer(), &answer, &code, &tablet_identity, &offer_transcript, NOW).unwrap();
    assert_eq!(phone_digits, tablet_digits);

    // The user confirms: the tablet enters the list and receives the history key.
    let (entry, packets) = phone.client.link_finish(&tablet.peer(), &tablet_identity, NOW).unwrap();
    phone.entries.push((entry.encoded, entry.signature));
    assert_eq!(packets.len(), 1);
    assert_eq!(tablet.receive_detached(&phone.peer(), &packets[0], NOW).unwrap().0, Notice::HistoryKey);
    tablet.accept_list(&account, &phone.entries[1..], None).unwrap();
    assert_eq!(tablet.device().history().unwrap().current_epoch(), 1);
    assert_eq!(phone.list().active.len(), 2);
    // A whole history key is taken once, and only from the linking session.
    let again = phone.client.device().history().unwrap().device_transfer().unwrap();
    let (replayed, _) = phone.client.device().send_detached(&tablet.peer(), 2, &again, None).unwrap();
    assert_eq!(tablet.receive_detached(&phone.peer(), &replayed, NOW).err(), Some(Error::Rejected));

    // A week later the phone rotates the history key. The tablet follows once the service
    // has moved the account.
    let later = NOW + 8 * DAY;
    assert!(phone.client.history_rotation_due(later).unwrap());
    assert!(!phone.client.history_rotation_due(NOW + DAY).unwrap());
    let rotation = phone.client.rotate_history().unwrap();
    assert_eq!((rotation.packets.len(), rotation.new_epoch), (1, 2));
    assert_eq!(tablet.receive_detached(&phone.peer(), &rotation.packets[0].1, later).unwrap().0, Notice::HistoryKey);
    assert_eq!(tablet.device().history().unwrap().current_epoch(), 1);
    assert_eq!(tablet.confirm_history(2, &[0; 32], later).err(), Some(Error::Rejected));
    tablet.confirm_history(2, &rotation.check, later).unwrap();
    phone.client.confirm_history(2, &rotation.check, later).unwrap();
    assert_eq!((tablet.device().history().unwrap().current_epoch(), phone.client.device().history().unwrap().current_epoch()), (2, 2));
    assert!(!phone.client.history_rotation_due(later + DAY).unwrap());

    // The tablet cannot use a session and asks for a new one, at most once an hour.
    let asked = tablet.ask_for_session(&phone.peer(), [9; 16], later).unwrap().unwrap();
    assert!(tablet.ask_for_session(&phone.peer(), [9; 16], later + 60_000).unwrap().is_none());
    assert_eq!(phone.client.receive_detached(&tablet.peer(), &asked, later).unwrap().0, Notice::SessionDropped);
    assert!(!phone.client.device().has_session(&tablet.peer()).unwrap());
}

#[test]
fn starting_from_zero_expels_every_device_and_cannot_be_undone() {
    let directory = Directory::new("zero");
    let (mut alice, mut bob, mut log) = connected(&directory);
    let accounts = [bob.account_id.clone()];
    let sent = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"before"), NOW).unwrap();
    deliver(&mut bob, &alice, &sent, NOW).unwrap();
    alice.client.set_verified(&bob.account_id, true).unwrap();

    // Bob starts from zero on a new phone.
    let old_list = bob.list();
    let store = Store::open(&directory.0.join("new-phone.db"), &STORAGE_KEY, 0, random(7000)).unwrap();
    let (fresh, entry, _) = Client::create(store, &bob.account_id, random(7001), NOW, 1, old_list.head).unwrap();
    log.record(&fresh.device_list(&bob.account_id).unwrap().unwrap());
    alice.sync(&log, NOW);

    // Alice sees a change of keys: Bob's old phone is gone, the new one is his only device,
    // and he is no longer verified.
    let change = alice.client.accept_list(&bob.account_id, &[(entry.encoded, entry.signature)], Some(&log.proof(&bob.account_id))).unwrap();
    assert!(change.new_era);
    assert_eq!(change.removed, vec![bob.peer().device_id]);
    assert_eq!(alice.client.recipients(&accounts).unwrap(), vec![fresh.peer()]);
    assert!(!alice.client.is_verified(&bob.account_id).unwrap());
    assert!(!alice.client.device().has_session(&bob.peer()).unwrap());

    // The old phone can do nothing about it: what it signs belongs to an era that is over.
    let late = bob.client.remove_device(fresh.peer().device_id, NOW);
    assert!(late.is_err());
    let added = bob.client.add_device([0x55; 16], &signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([0x51; 32]), ml_dsa: Zeroizing::new([0x52; 32]) }).unwrap(), NOW).unwrap();
    assert_eq!(alice.client.accept_list(&bob.account_id, &[(added.encoded, added.signature)], None).err(), Some(Error::Rejected));
    assert_eq!(alice.client.recipients(&accounts).unwrap(), vec![fresh.peer()]);
    // The new phone starts with nothing verified.
    assert!(!fresh.is_verified(&alice.account_id).unwrap_or(false));
}

#[test]
fn a_deleted_first_message_still_opens_the_session() {
    let directory = Directory::new("deleted-first");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone()];
    // The message that carries the setup is deleted at the service before Bob fetches it.
    let first = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"1"), NOW).unwrap();
    let second = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"2"), NOW).unwrap();
    bob.client.receive_deleted(&alice.peer(), &first.object.content_hash, &first.packets[0].1, true, NOW).unwrap();
    deliver(&mut bob, &alice, &second, NOW).unwrap();
    assert_eq!(read(&mut bob, &alice, &second), b"2");
}

#[test]
fn deleted_messages_advance_the_session_and_old_records_are_cleared() {
    let directory = Directory::new("deleted");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone()];
    let first = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"1"), NOW).unwrap();
    deliver(&mut bob, &alice, &first, NOW).unwrap();
    alice.client.device().accepted(&bob.peer(), 0).unwrap();

    // The second message is deleted at the service before Bob fetches it. Bob still gets
    // the packet, marked as deleted, and opens it so that the third one finds its place.
    let second = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"2"), NOW).unwrap();
    let third = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"3"), NOW).unwrap();
    bob.client.receive_deleted(&alice.peer(), &second.object.content_hash, &second.packets[0].1, true, NOW).unwrap();
    assert_eq!(bob.client.device().read(&second.object.bytes, &CONVERSATION, &message_id(&second.object.bytes), &alice.peer()).err(), Some(Error::State));
    deliver(&mut bob, &alice, &third, NOW).unwrap();
    assert_eq!(read(&mut bob, &alice, &third), b"3");
    // The packet of a deleted message cannot be used twice, nor with another hash.
    assert_eq!(bob.client.receive_deleted(&alice.peer(), &second.object.content_hash, &second.packets[0].1, true, NOW).err(), Some(Error::Rejected));

    // A policy that asks for a later protocol version stops this build from writing; what
    // it has received stays readable.
    alice.client.accept_policy(&authority().newer_version, &authority().roots, NOW).unwrap();
    assert_eq!(alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"4"), NOW).err(), Some(Error::State));

    // Much later, with every key renewed and the old ones deleted, the record of the setup
    // Bob accepted is cleared; the setup itself can no longer be opened either.
    let later = NOW + 200 * DAY;
    bob.client.maintenance(later, true).unwrap();
    bob.client.maintenance(later + DAY, true).unwrap();
    let delivery = Delivery { from: &alice.peer(), conversation_id: &CONVERSATION, message_id: &[9; 16], content_hash: &first.object.content_hash, packet: &first.packets[0].1 };
    assert!(bob.client.receive(&delivery, true, later + DAY).is_err());
}

#[test]
fn two_users_verify_each_other_and_the_mark_follows_the_account() {
    let directory = Directory::new("verification");
    let (mut alice, mut bob, mut log) = connected(&directory);
    assert!(!alice.client.is_verified(&bob.account_id).unwrap());

    // Both see the same sixty digits.
    let digits = alice.client.verification_digits(&bob.account_id).unwrap();
    assert_eq!(digits, bob.client.verification_digits(&alice.account_id).unwrap());
    assert_eq!(digits.len(), 60);

    // Alice scans the code on Bob's screen.
    let shown = bob.client.verification_code(&alice.account_id).unwrap();
    assert_eq!(alice.client.verify_scanned(&shown).unwrap().0, bob.account_id);
    assert!(alice.client.is_verified(&bob.account_id).unwrap());
    // Scanning verifies in one direction: Bob has not looked at Alice's screen yet.
    assert!(!bob.client.is_verified(&alice.account_id).unwrap());
    // Bob compares the digits instead and confirms.
    bob.client.set_verified(&alice.account_id, true).unwrap();
    assert!(bob.client.is_verified(&alice.account_id).unwrap());

    // A code made for another contact, or one's own, is not accepted.
    assert_eq!(bob.client.verify_scanned(&shown).err(), Some(Error::Input));
    let mut altered = shown.clone();
    altered[0] = 3;
    assert_eq!(alice.client.verify_scanned(&altered).err(), Some(Error::Input));

    // Bob adds a device and renews his keys: nothing changes for Alice.
    let added = bob.client.add_device([0x77; 16], &signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([0x71; 32]), ml_dsa: Zeroizing::new([0x72; 32]) }).unwrap(), NOW).unwrap();
    bob.entries.push((added.encoded, added.signature));
    alice.client.accept_list(&bob.account_id, &bob.entries[1..], None).unwrap();
    bob.client.maintenance(NOW + 8 * DAY, true).unwrap();
    assert!(alice.client.is_verified(&bob.account_id).unwrap());
    assert_eq!(alice.client.verification_digits(&bob.account_id).unwrap(), digits);

    // Someone starts Bob's account from zero: the mark no longer holds, and the digits
    // change.
    let store = Store::open(&directory.0.join("zero.db"), &STORAGE_KEY, 0, random(8800)).unwrap();
    let (fresh, entry, _) = Client::create(store, &bob.account_id, random(8801), NOW, 1, bob.list().head).unwrap();
    log.record(&fresh.device_list(&bob.account_id).unwrap().unwrap());
    alice.sync(&log, NOW);
    let change = alice.client.accept_list(&bob.account_id, &[(entry.encoded, entry.signature)], Some(&log.proof(&bob.account_id))).unwrap();
    assert!(change.new_era);
    assert!(!alice.client.is_verified(&bob.account_id).unwrap());
    assert_ne!(alice.client.verification_digits(&bob.account_id).unwrap(), digits);
}

#[test]
fn a_verification_that_does_not_match_raises_an_alert() {
    let directory = Directory::new("verification-mismatch");
    let (mut alice, bob, _log) = connected(&directory);
    // The code on Bob's screen says his device holds another first entry for Alice than the
    // one her list really starts with: someone showed Bob another list for her.
    let mut shown = bob.client.verification_code(&alice.account_id).unwrap();
    let last = shown.len() - 1;
    shown[last] ^= 1;
    assert_eq!(alice.client.verify_scanned(&shown).err(), Some(Error::Rejected));
    assert!(!alice.client.is_verified(&bob.account_id).unwrap());
    assert!(alice.client.alerted().unwrap().is_some());
}

#[test]
fn verified_contacts_follow_the_user_to_a_new_device_and_between_devices() {
    let directory = Directory::new("marks");
    let mut log = Log::default();
    let mut phone = user(&directory, 2, &mut log);
    let mut carol = user(&directory, 3, &mut log);
    let dave = user(&directory, 4, &mut log);
    let account = phone.account_id.clone();
    for contact in [&carol, &dave] {
        phone.sync(&log, NOW);
        phone.client.accept_list(&contact.account_id, &contact.entries, Some(&log.proof(&contact.account_id))).unwrap();
    }
    // The user verified Carol on the phone before having a tablet.
    assert!(phone.client.set_verified(&carol.account_id, true).unwrap().is_empty());

    // The tablet is linked.
    let store = Store::open(&directory.0.join("tablet.db"), &STORAGE_KEY, 0, random(5000)).unwrap();
    let (mut tablet, tablet_identity, maintenance) = Client::join(store, &account, random(5001), NOW).unwrap();
    tablet.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
    let tablet_setup_key = maintenance.setup_key.unwrap();
    let code = LinkCode::decode(&tablet.link_code(NOW).unwrap(), NOW).unwrap();
    let (offer, offer_transcript) = phone.client.link_offer(&code, &tablet_identity, (&tablet_setup_key.encoded, &tablet_setup_key.signature), NOW).unwrap();
    let (answer, _) = tablet.link_accept(&phone.peer(), &offer, &phone.entries, (&phone.setup_key.encoded, &phone.setup_key.signature), NOW).unwrap();
    phone.client.link_digits(&tablet.peer(), &answer, &code, &tablet_identity, &offer_transcript, NOW).unwrap();
    let (entry, packets) = phone.client.link_finish(&tablet.peer(), &tablet_identity, NOW).unwrap();
    phone.entries.push((entry.encoded, entry.signature));
    // The history key, then the contacts the user had verified.
    assert_eq!(packets.len(), 2);
    assert_eq!(tablet.receive_detached(&phone.peer(), &packets[0], NOW).unwrap().0, Notice::HistoryKey);
    assert_eq!(tablet.receive_detached(&phone.peer(), &packets[1], NOW).unwrap().0, Notice::Verified);
    tablet.accept_list(&account, &phone.entries[1..], None).unwrap();

    // The tablet has Carol verified without the user doing anything, once it knows her list.
    assert!(!tablet.is_verified(&carol.account_id).unwrap());
    tablet.accept_list(&carol.account_id, &carol.entries, None).unwrap();
    assert!(tablet.is_verified(&carol.account_id).unwrap());
    tablet.accept_list(&dave.account_id, &dave.entries, None).unwrap();
    assert!(!tablet.is_verified(&dave.account_id).unwrap());

    // Later the user verifies Dave on the phone: the tablet follows.
    let sent = phone.client.set_verified(&dave.account_id, true).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, tablet.peer());
    assert_eq!(tablet.receive_detached(&phone.peer(), &sent[0].1, NOW).unwrap().0, Notice::Verified);
    assert!(tablet.is_verified(&dave.account_id).unwrap());
    // And removes the mark from Carol: the tablet follows that too.
    let sent = phone.client.set_verified(&carol.account_id, false).unwrap();
    tablet.receive_detached(&phone.peer(), &sent[0].1, NOW).unwrap();
    assert!(!tablet.is_verified(&carol.account_id).unwrap());

    // A contact cannot tell this device whom its user has verified.
    log.record(&phone.list());
    carol.sync(&log, NOW);
    carol.learn(&phone, &log, NOW);
    carol.client.prepare_session(&phone.peer(), b"", NOW).unwrap();
    phone.client.accept_keys(&carol.peer(), None, Some((&carol.receive_key.encoded, &carol.receive_key.signature)), NOW).unwrap();
    let forged = ecpqai_core::linking::Control::Verified(vec![ecpqai_core::linking::Mark { account_id: carol.account_id.clone(), era: 0, origin: carol.list().genesis, verified: true }]).encode();
    let (packet, _) = carol.client.device().send_detached(&phone.peer(), 3, &forged, None).unwrap();
    assert!(!phone.client.is_verified(&carol.account_id).unwrap());
    assert_eq!(phone.client.receive_detached(&carol.peer(), &packet, NOW).err(), Some(Error::Rejected));
    assert!(!phone.client.is_verified(&carol.account_id).unwrap());

    // The marks can also be kept by the application where the user's other clients read
    // them: what one device exports another takes in.
    let exported = phone.client.export_verified().unwrap();
    let store = Store::open(&directory.0.join("other.db"), &STORAGE_KEY, 0, random(5200)).unwrap();
    let (mut other, _, _) = Client::join(store, &account, random(5201), NOW).unwrap();
    other.import_verified(&exported).unwrap();
    other.accept_list(&dave.account_id, &dave.entries, None).unwrap();
    assert!(other.is_verified(&dave.account_id).unwrap());
    assert_eq!(other.import_verified(&exported[..exported.len() - 1]).err(), Some(Error::Input));

    // The verification screen can say since when a contact has its keys.
    assert_eq!(phone.client.keys_since(&dave.account_id).unwrap(), NOW);
}

#[test]
fn emptying_the_account_erases_history_and_keeps_devices_and_contacts() {
    let directory = Directory::new("empty");
    let (mut alice, mut bob, _log) = connected(&directory);
    let accounts = [bob.account_id.clone(), alice.account_id.clone()];
    bob.client.prepare_session(&alice.peer(), b"", NOW).unwrap();
    alice.client.set_verified(&bob.account_id, true).unwrap();

    let sent = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"old"), NOW).unwrap();
    let inbound = deliver(&mut bob, &alice, &sent, NOW).unwrap();
    let (alice_capsule, bob_capsule) = (sent.capsule.unwrap(), inbound.incoming.capsule.unwrap());
    let id = message_id(&sent.object.bytes);
    let me = alice.peer();
    alice.client.device().accepted(&bob.peer(), 0).unwrap();

    // Alice empties her account. The service erases her objects and capsules and moves her
    // history to the new epoch; no link to the old key is given.
    let emptied = alice.client.empty_account().unwrap();
    assert!(emptied.link.is_empty());
    assert_eq!(emptied.new_epoch, 2);
    alice.client.account_emptied(emptied.new_epoch, &emptied.check, NOW).unwrap();

    // What was hers cannot be read any more, neither from the packet key nor from history.
    assert!(alice.client.device().read(&sent.object.bytes, &CONVERSATION, &id, &me).is_err());
    assert!(alice.client.device().read_history(&sent.object.bytes, &alice_capsule, &CONVERSATION, &id, &me).is_err());
    // Bob's copy is his own: he did not empty anything.
    assert_eq!(bob.client.device().read_history(&sent.object.bytes, &bob_capsule, &CONVERSATION, &id, &alice.peer()).unwrap().body, b"old");

    // Devices, sessions, contacts and verification are as they were: the next message
    // goes out on the same session, small, with no change of keys for Bob to see.
    assert_eq!(alice.client.recipients(&accounts).unwrap(), vec![bob.peer()]);
    assert!(alice.client.is_verified(&bob.account_id).unwrap());
    assert_eq!(alice.list().seq, 0);
    let next = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"new"), NOW).unwrap();
    assert_eq!(next.packets[0].1.len(), 79);
    assert_eq!(deliver(&mut bob, &alice, &next, NOW).unwrap().actions, Vec::<Action>::new());
    // New history is kept under the new key.
    let capsule = next.capsule.unwrap();
    assert_eq!(&capsule[..4], &[0, 0, 0, 2]);
    assert_eq!(alice.client.device().read_history(&next.object.bytes, &capsule, &CONVERSATION, &message_id(&next.object.bytes), &me).unwrap().body, b"new");
}

#[test]
fn a_deleted_message_still_reports_a_newer_list_of_its_sender() {
    let directory = Directory::new("deleted-newer-list");
    let (mut alice, mut bob, mut log) = connected(&directory);
    let first = alice.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"1"), NOW).unwrap();
    deliver(&mut bob, &alice, &first, NOW).unwrap();
    alice.client.device().accepted(&bob.peer(), 0).unwrap();

    // Alice adds a device once the session is running. Her next message is deleted at the
    // service before Bob fetches it; its packet still says her list moved on, and Bob acts
    // on it as on any packet: he asks for the list and holds sending until it is proved.
    let added = alice.client.add_device([0x21; 16], &signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([0x21; 32]), ml_dsa: Zeroizing::new([0x22; 32]) }).unwrap(), NOW).unwrap();
    alice.entries.push((added.encoded, added.signature));
    log.record(&alice.list());
    let second = alice.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"2"), NOW).unwrap();
    let packet = &second.packets.iter().find(|(peer, _)| peer == &bob.peer()).unwrap().1;
    let (_, actions) = bob.client.receive_deleted(&alice.peer(), &second.object.content_hash, packet, true, NOW).unwrap();
    assert!(actions.contains(&Action::FetchList(alice.account_id.clone())));
    let accounts = [alice.account_id.clone()];
    assert_eq!(bob.client.recipients(&accounts).err(), Some(Error::State));
    bob.sync(&log, NOW);
    bob.client.accept_list(&alice.account_id, &alice.entries[1..], Some(&log.proof(&alice.account_id))).unwrap();
    assert_eq!(bob.client.recipients(&accounts).unwrap().len(), 2);
}

#[test]
fn a_newer_list_seen_in_a_packet_holds_sending_until_proved_even_after_a_restart() {
    let directory = Directory::new("observed-list");
    let mut log = Log::default();
    let mut alice = user(&directory, 1, &mut log);
    let mut bob = user(&directory, 2, &mut log);
    alice.sync(&log, NOW);
    bob.sync(&log, NOW);
    alice.learn(&bob, &log, NOW);
    bob.learn(&alice, &log, NOW);

    // Alice adds a device after Bob learned her list, and the log records her new list.
    let added = alice.client.add_device([0x21; 16], &signature::public_key(&signature::PrivateKey { ed25519: Zeroizing::new([0x21; 32]), ml_dsa: Zeroizing::new([0x22; 32]) }).unwrap(), NOW).unwrap();
    alice.entries.push((added.encoded, added.signature));
    log.record(&alice.list());

    // Her setup to Bob says her list has moved on. Bob asks for it, and until he holds it
    // with a proof he sends to none of her devices: sending to the list he holds would leave
    // out the device she added.
    alice.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
    let sent = alice.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"hi"), NOW).unwrap();
    let inbound = deliver(&mut bob, &alice, &sent, NOW).unwrap();
    assert!(inbound.actions.contains(&Action::FetchList(alice.account_id.clone())));
    let accounts = [alice.account_id.clone()];
    assert_eq!(bob.client.recipients(&accounts).err(), Some(Error::State));

    // What the packet said was stored with it: a restart does not forget it.
    let (file, account_id, device_id, held) = (bob.store_file.clone(), bob.account_id.clone(), bob.peer().device_id, bob.held_checkpoint);
    drop(bob);
    let mut bob = Client::open(Store::open(&file, &STORAGE_KEY, 0, random(9000)).unwrap(), &account_id, &device_id, random(9001)).unwrap();
    assert_eq!(bob.recipients(&accounts).err(), Some(Error::State));

    // A list without a proof is not enough; the list the log proves releases sending.
    bob.accept_list(&alice.account_id, &alice.entries[1..], None).unwrap();
    assert_eq!(bob.recipients(&accounts).err(), Some(Error::State));
    bob.accept_checkpoint(&log.note(NOW), &log.consistency_from(held), NOW).unwrap();
    bob.accept_list(&alice.account_id, &[], Some(&log.proof(&alice.account_id))).unwrap();
    assert_eq!(bob.recipients(&accounts).unwrap().len(), 2);
}

#[test]
fn remaining_packets_go_only_to_verified_devices_and_stop_on_an_alert() {
    let directory = Directory::new("send-remaining");
    let (mut alice, bob, _log) = connected(&directory);
    let sent = alice.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"1"), NOW).unwrap();
    let id = message_id(&sent.object.bytes);

    // Devices that no verified list holds get nothing, whoever names them.
    let stranger = Peer { account_id: bob.account_id.clone(), device_id: [0x44; 16] };
    let unknown = Peer { account_id: vec![9; 16], device_id: [0x45; 16] };
    for peer in [stranger, unknown] {
        assert_eq!(alice.client.send_remaining(&CONVERSATION, &id, &[bob.peer(), peer]).err(), Some(Error::State));
    }
    assert!(alice.client.send_remaining(&CONVERSATION, &id, &[bob.peer()]).is_ok());

    // An alert stops these packets as it stops every other.
    let mut shown = bob.client.verification_code(&alice.account_id).unwrap();
    let last = shown.len() - 1;
    shown[last] ^= 1;
    assert_eq!(alice.client.verify_scanned(&shown).err(), Some(Error::Rejected));
    assert_eq!(alice.client.send_remaining(&CONVERSATION, &id, &[bob.peer()]).err(), Some(Error::State));
}

/// A device with the account and device identifiers of `of` and an identity of its own:
/// what a service that forges a sender would present.
fn impostor(directory: &Directory, of: &User, seed: u64, log: &Log) -> User {
    let store_file = directory.0.join(format!("impostor-{seed}.db"));
    let store = Store::open(&store_file, &STORAGE_KEY, 0, random(seed)).unwrap();
    // The device identifier is the first draw; the identity comes from the following ones.
    let (mut first, mut rest) = (random(u64::from(of.account_id[0]) * 1000 + 1), random(seed + 1));
    let mut drawn = false;
    let forked: Random = Box::new(move |out: &mut [u8]| if std::mem::replace(&mut drawn, true) { rest(out) } else { first(out) });
    let (client, entry, maintenance) = Client::create(store, &of.account_id, forked, NOW, 0, [0; 64]).unwrap();
    let mut user = User { client, account_id: of.account_id.clone(), entries: vec![(entry.encoded, entry.signature)], setup_key: maintenance.setup_key.clone().unwrap(), receive_key: maintenance.receive_key.clone().unwrap(), store_file, held_checkpoint: 0 };
    user.sync(log, NOW);
    user
}

/// A packet without a setup for a session nobody set up.
fn invented_packet(sid: u8) -> Vec<u8> {
    let mut packet = vec![0x10];
    packet.extend_from_slice(&[sid; 8]);
    packet.extend_from_slice(&[0; 8 + 12]);
    packet.extend_from_slice(&[0xaa; 32]);
    packet
}

#[test]
fn nothing_is_kept_from_a_device_whose_setup_failed_its_signature() {
    let directory = Directory::new("ignored");
    let (alice, mut bob, log) = connected(&directory);
    let mut forger = impostor(&directory, &alice, 9000, &log);
    assert_eq!(forger.peer(), alice.peer());
    forger.learn(&bob, &log, NOW);
    forger.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
    let forged = forger.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"forged"), NOW).unwrap();

    // The setup opens, but it is not signed by the identity Alice's list holds: the packet
    // is refused and not kept (section 7.3).
    assert_eq!(deliver(&mut bob, &forger, &forged, NOW).err(), Some(Error::Rejected));
    // For an hour, nothing from that device is kept, whatever it carries.
    let packet = invented_packet(9);
    let delivery = Delivery { from: &alice.peer(), conversation_id: &CONVERSATION, message_id: &[9; 16], content_hash: &[0; 64], packet: &packet };
    assert_eq!(bob.client.receive(&delivery, true, NOW + 59 * 60 * 1000).err(), Some(Error::Rejected));
    assert_eq!(bob.client.receive_deleted(&alice.peer(), &[0; 64], &packet, true, NOW).err(), Some(Error::Rejected));
    // Then it is listened to again.
    assert_eq!(bob.client.receive(&delivery, true, NOW + 61 * 60 * 1000).err(), Some(Error::Waiting));
}

#[test]
fn a_message_whose_setup_waits_for_the_senders_list_is_kept_and_opens_later() {
    let directory = Directory::new("setup-waits");
    let mut log = Log::default();
    let mut alice = user(&directory, 1, &mut log);
    let mut bob = user(&directory, 2, &mut log);
    alice.sync(&log, NOW);
    bob.sync(&log, NOW);
    alice.learn(&bob, &log, NOW);
    alice.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
    let sent = alice.client.send(&CONVERSATION, std::slice::from_ref(&bob.account_id), message::KEPT, &text(b"first"), NOW).unwrap();

    // Bob does not have Alice's list yet: the setup cannot be checked and the packet waits.
    // The service is told it arrived, so it is kept here (section 7.7).
    assert_eq!(deliver(&mut bob, &alice, &sent, NOW).err(), Some(Error::Waiting));
    bob.learn(&alice, &log, NOW);
    let sid = ecpqai_core::packet::Packet::decode(&sent.packets[0].1).unwrap().sid;
    let opened = bob.client.retry(&alice.peer(), &sid, NOW).unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].1, message_id(&sent.object.bytes));
    assert_eq!(read(&mut bob, &alice, &sent), b"first");
    // Opened once: a second retry, or the same packet again, brings nothing new.
    assert!(bob.client.retry(&alice.peer(), &sid, NOW).unwrap().is_empty());
    assert!(!deliver(&mut bob, &alice, &sent, NOW).unwrap().incoming.new);
}

#[test]
fn a_detached_packet_whose_setup_waits_is_kept_and_processed_later() {
    let directory = Directory::new("detached-waits");
    let mut log = Log::default();
    let mut alice = user(&directory, 1, &mut log);
    let mut bob = user(&directory, 2, &mut log);
    alice.sync(&log, NOW);
    bob.sync(&log, NOW);
    bob.learn(&alice, &log, NOW);
    bob.client.prepare_session(&alice.peer(), b"", NOW).unwrap();
    // Bob asks Alice for a new session on the session it has just set up; the packet carries
    // the setup, and Alice has not fetched Bob's list yet.
    let asked = bob.client.ask_for_session(&alice.peer(), [9; 16], NOW).unwrap().unwrap();
    assert_eq!(alice.client.receive_detached(&bob.peer(), &asked, NOW).err(), Some(Error::Waiting));
    let sid = ecpqai_core::packet::Packet::decode(&asked).unwrap().sid;
    assert_eq!(alice.client.waiting_sessions(&bob.peer(), NOW).unwrap(), vec![sid]);

    alice.learn(&bob, &log, NOW);
    // Messages are tried apart from detached packets; the detached one is processed once.
    assert!(alice.client.retry(&bob.peer(), &sid, NOW).unwrap().is_empty());
    let processed = alice.client.retry_detached(&bob.peer(), &sid, NOW).unwrap();
    assert_eq!(processed.len(), 1);
    assert_eq!(processed[0].0, Notice::SessionDropped);
    assert!(alice.client.retry_detached(&bob.peer(), &sid, NOW).unwrap().is_empty());
    assert!(alice.client.waiting_sessions(&bob.peer(), NOW).unwrap().is_empty());
}

#[test]
fn a_deleted_message_whose_setup_waits_is_kept_and_opens_the_session_later() {
    let directory = Directory::new("deleted-waits");
    let mut log = Log::default();
    let mut alice = user(&directory, 1, &mut log);
    let mut bob = user(&directory, 2, &mut log);
    alice.sync(&log, NOW);
    bob.sync(&log, NOW);
    alice.learn(&bob, &log, NOW);
    alice.client.prepare_session(&bob.peer(), b"", NOW).unwrap();
    let accounts = [bob.account_id.clone()];
    let first = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"1"), NOW).unwrap();
    // The first message was deleted before Bob fetched it, and Bob has not Alice's list yet.
    assert_eq!(bob.client.receive_deleted(&alice.peer(), &first.object.content_hash, &first.packets[0].1, true, NOW).err(), Some(Error::Waiting));
    let sid = ecpqai_core::packet::Packet::decode(&first.packets[0].1).unwrap().sid;
    assert_eq!(bob.client.waiting_sessions(&alice.peer(), NOW).unwrap(), vec![sid]);
    // The service took the packet, so the setup no longer travels with the next one.
    alice.client.device().accepted(&bob.peer(), 0).unwrap();
    let second = alice.client.send(&CONVERSATION, &accounts, message::KEPT, &text(b"2"), NOW).unwrap();
    assert!(ecpqai_core::packet::Packet::decode(&second.packets[0].1).unwrap().setup.is_none());

    bob.learn(&alice, &log, NOW);
    assert!(bob.client.retry(&alice.peer(), &sid, NOW).unwrap().is_empty());
    assert!(bob.client.waiting_sessions(&alice.peer(), NOW).unwrap().is_empty());
    deliver(&mut bob, &alice, &second, NOW).unwrap();
    assert_eq!(read(&mut bob, &alice, &second), b"2");
}

// Membership of conversations (section 8.7).

mod membership_chains {
    use super::*;
    use ecpqai_core::membership::{Change, Observation, Role};

    const GROUP: [u8; 16] = [0xd1; 16];

    fn add(user: &User, role: Role) -> Change {
        Change::Add { account_id: user.account_id.clone(), role }
    }

    fn signed(published: Published) -> (Vec<u8>, Vec<u8>) {
        (published.encoded, published.signature)
    }

    /// Alice, Bob, Carol and Dave know each other; Alice has sessions to the others.
    fn four(directory: &Directory) -> (User, User, User, User, Log) {
        let mut log = Log::default();
        let mut users: Vec<User> = (1..=4).map(|tag| user(directory, tag, &mut log)).collect();
        for user in &mut users {
            user.sync(&log, NOW);
        }
        for i in 0..users.len() {
            for j in 0..users.len() {
                if i != j {
                    let (a, b) = if i < j { let (l, r) = users.split_at_mut(j); (&mut l[i], &r[0]) } else { let (l, r) = users.split_at_mut(i); (&mut r[0], &l[j]) };
                    a.learn(b, &log, NOW);
                }
            }
        }
        for j in 1..users.len() {
            let peer = users[j].peer();
            users[0].client.prepare_session(&peer, b"", NOW).unwrap();
        }
        let dave = users.pop().unwrap();
        let carol = users.pop().unwrap();
        let bob = users.pop().unwrap();
        let alice = users.pop().unwrap();
        (alice, bob, carol, dave, log)
    }

    #[test]
    fn group_messages_go_only_to_the_members_of_the_chain() {
        let directory = Directory::new("membership");
        let (mut alice, mut bob, carol, dave, _log) = four(&directory);
        let members = [alice.account_id.clone(), bob.account_id.clone(), carol.account_id.clone()];

        // Without a chain the client sends where it is told, as for two accounts.
        assert!(alice.client.membership(&GROUP).unwrap().is_none());
        let first = alice.client.sign_membership(&GROUP, vec![add(&alice, Role::Administrator), add(&bob, Role::Member), add(&carol, Role::Member)], NOW).unwrap();
        // Signing stores nothing until the entry is accepted.
        assert!(alice.client.membership(&GROUP).unwrap().is_none());
        let mut chain = vec![signed(first)];
        assert_eq!(alice.client.accept_membership(&GROUP, &chain, NOW).unwrap(), (Some(0), Vec::new()));
        assert_eq!(bob.client.accept_membership(&GROUP, &chain, NOW).unwrap(), (Some(0), Vec::new()));

        let sent = alice.client.send(&GROUP, &members, message::KEPT, &text(b"hello group"), NOW).unwrap();
        assert_eq!(sent.packets.len(), 2);
        // Dave is not a member: whatever the service says, nothing goes to him.
        let with_dave = [members.to_vec(), vec![dave.account_id.clone()]].concat();
        assert_eq!(alice.client.send(&GROUP, &with_dave, message::KEPT, &text(b"psst"), NOW).err(), Some(Error::Rejected));

        // Bob is a member and cannot add Dave.
        assert_eq!(bob.client.sign_membership(&GROUP, vec![add(&dave, Role::Member)], NOW).err(), Some(Error::Rejected));
        // Alice removes Carol. Until Alice accepts her own entry, her chain is unchanged.
        let removal = alice.client.sign_membership(&GROUP, vec![Change::Remove { account_id: carol.account_id.clone() }], NOW + 1).unwrap();
        chain.push(signed(removal));
        assert_eq!(alice.client.accept_membership(&GROUP, &chain, NOW + 1).unwrap().0, Some(1));
        assert_eq!(bob.client.accept_membership(&GROUP, &chain[1..], NOW + 1).unwrap().0, Some(1));
        assert_eq!(alice.client.send(&GROUP, &members, message::KEPT, &text(b"to carol"), NOW).err(), Some(Error::Rejected));
        let held = bob.client.membership(&GROUP).unwrap().unwrap();
        assert!(!held.is_member(&carol.account_id) && held.was_member(&carol.account_id));
        assert_eq!(alice.client.send(&GROUP, &members[..2], message::KEPT, &text(b"without carol"), NOW).unwrap().packets.len(), 1);

        // Bob hears of a different entry at a position he holds: he stops sending there.
        let head = held.head();
        assert_eq!(bob.client.observe_membership(&GROUP, 1, &head[..16]).unwrap(), Observation::Same);
        assert_eq!(bob.client.observe_membership(&GROUP, 2, &[0; 16]).unwrap(), Observation::Behind);
        assert_eq!(bob.client.observe_membership(&GROUP, 1, &[0; 16]).unwrap(), Observation::Fork);
        bob.client.prepare_session(&alice.peer(), b"", NOW).unwrap();
        assert_eq!(bob.client.send(&GROUP, &members[..2], message::KEPT, &text(b"stopped"), NOW).err(), Some(Error::State));
        assert_eq!(bob.client.sign_membership(&GROUP, vec![Change::Remove { account_id: bob.account_id.clone() }], NOW).err(), Some(Error::State));
        // Forgetting the conversation drops the chain.
        bob.client.forget_membership(&GROUP).unwrap();
        assert!(bob.client.membership(&GROUP).unwrap().is_none());

        // A device whose account is no longer a member sends nothing to the conversation.
        let mut carol = carol;
        carol.client.accept_membership(&GROUP, &chain, NOW + 1).unwrap();
        carol.client.prepare_session(&alice.peer(), b"", NOW).unwrap();
        assert_eq!(carol.client.send(&GROUP, &members[..1], message::KEPT, &text(b"still here?"), NOW).err(), Some(Error::State));
    }

    #[test]
    fn entries_wait_for_the_signers_lists() {
        let directory = Directory::new("membership-fetch");
        let mut log = Log::default();
        let mut alice = user(&directory, 1, &mut log);
        let mut erin = user(&directory, 5, &mut log);
        alice.sync(&log, NOW);
        erin.sync(&log, NOW);
        alice.learn(&erin, &log, NOW);
        let chain = vec![signed(alice.client.sign_membership(&GROUP, vec![add(&alice, Role::Administrator), add(&erin, Role::Member)], NOW).unwrap())];
        // Erin has not seen Alice's list: she is told to fetch it, and holds nothing yet.
        assert_eq!(erin.client.accept_membership(&GROUP, &chain, NOW).unwrap(), (None, vec![Action::FetchList(alice.account_id.clone())]));
        assert!(erin.client.membership(&GROUP).unwrap().is_none());
        // A list without a transparency proof is not enough either.
        erin.client.accept_list(&alice.account_id, &alice.entries, None).unwrap();
        assert_eq!(erin.client.accept_membership(&GROUP, &chain, NOW).unwrap().0, None);
        erin.client.accept_list(&alice.account_id, &[], Some(&log.proof(&alice.account_id))).unwrap();
        assert_eq!(erin.client.accept_membership(&GROUP, &chain, NOW).unwrap(), (Some(0), Vec::new()));
    }

    #[test]
    fn an_entry_of_a_removed_device_counts_only_under_a_later_administrator() {
        let directory = Directory::new("membership-removed");
        let mut log = Log::default();
        let mut alice = user(&directory, 1, &mut log);
        let mut bob = user(&directory, 2, &mut log);
        let mut erin = user(&directory, 5, &mut log);

        // Alice's tablet joins her account.
        let store = Store::open(&directory.0.join("tablet.db"), &STORAGE_KEY, 0, random(7000)).unwrap();
        let (mut tablet, identity, _) = Client::join(store, &alice.account_id, random(7001), NOW).unwrap();
        let added = alice.client.add_device(tablet.peer().device_id, &identity, NOW).unwrap();
        alice.entries.push((added.encoded, added.signature));
        log.record(&alice.list());
        tablet.accept_list(&alice.account_id, &alice.entries, None).unwrap();
        tablet.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
        for user in [&mut alice, &mut bob, &mut erin] {
            user.sync(&log, NOW);
        }
        bob.learn(&alice, &log, NOW);
        alice.learn(&bob, &log, NOW);

        // The tablet founds the conversation for Alice and Bob.
        let mut chain = vec![signed(tablet.sign_membership(&GROUP, vec![Change::Add { account_id: alice.account_id.clone(), role: Role::Administrator }, add(&bob, Role::Member)], NOW).unwrap())];
        assert_eq!(bob.client.accept_membership(&GROUP, &chain, NOW).unwrap().0, Some(0));
        assert_eq!(alice.client.accept_membership(&GROUP, &chain, NOW).unwrap().0, Some(0));

        // The tablet is removed from Alice's account.
        let removed = alice.client.remove_device(tablet.peer().device_id, NOW + 1).unwrap();
        alice.entries.push((removed.encoded, removed.signature));
        log.record(&alice.list());
        erin.sync(&log, NOW + 1);
        erin.learn(&alice, &log, NOW + 1);

        // Erin, who sees the chain for the first time, cannot rely on an entry whose signer
        // has left: its key could have been taken.
        assert_eq!(erin.client.accept_membership(&GROUP, &chain, NOW + 1).err(), Some(Error::Rejected));
        // Nor can a device of Alice's own account that had not accepted it before.
        let store = Store::open(&directory.0.join("laptop.db"), &STORAGE_KEY, 0, random(7100)).unwrap();
        let (mut laptop, identity, _) = Client::join(store, &alice.account_id, random(7101), NOW).unwrap();
        let laptop_added = alice.client.add_device(laptop.peer().device_id, &identity, NOW + 1).unwrap();
        alice.entries.push((laptop_added.encoded, laptop_added.signature));
        laptop.accept_list(&alice.account_id, &alice.entries, None).unwrap();
        laptop.accept_policy(&authority().policy, &authority().roots, NOW).unwrap();
        assert_eq!(laptop.accept_membership(&GROUP, &chain, NOW + 1).err(), Some(Error::Rejected));
        // Alice's phone, an administrator's active device that accepted the entry when it was
        // made, continues the chain; that covers the tablet's entry.
        chain.push(signed(alice.client.sign_membership(&GROUP, vec![add(&erin, Role::Member)], NOW + 2).unwrap()));
        // The phone signed with Alice's list after the laptop joined: Erin fetches it first.
        assert_eq!(erin.client.accept_membership(&GROUP, &chain, NOW + 2).unwrap(), (None, vec![Action::FetchList(alice.account_id.clone())]));
        log.record(&alice.list());
        erin.sync(&log, NOW + 2);
        erin.learn(&alice, &log, NOW + 2);
        assert_eq!(erin.client.accept_membership(&GROUP, &chain, NOW + 2).unwrap().0, Some(1));
        assert!(erin.client.membership(&GROUP).unwrap().unwrap().is_member(&erin.account_id));
    }
}
