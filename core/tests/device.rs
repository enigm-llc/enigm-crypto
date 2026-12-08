//! Two accounts with their stores: sessions, messages, history, loss of order and a
//! restored copy.

use std::path::{Path, PathBuf};

use ecpqai_core::device::{Delivery, Device, Peer, WAITING_LIFETIME};
use ecpqai_core::history::Keyring;
use ecpqai_core::keys::{Owner, ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey};
use ecpqai_core::message::{self, Content};
use ecpqai_core::packet::Packet;
use ecpqai_core::receiving::PrivateKeys;
use ecpqai_core::setup::{self, Claims, Own, Randomness};
use ecpqai_core::store::{Random, Store};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;
const STORAGE_KEY: [u8; 32] = [7; 32];
const CONVERSATION: [u8; 16] = [0xc0; 16];

fn random(seed: u64) -> Random {
    // A small generator, enough for values that only have to differ.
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
        let path = std::env::temp_dir().join(format!("ecpqai-device-{}-{name}", std::process::id()));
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

struct Keys {
    setup_key: SetupKey,
    setup_private_key: SetupPrivateKey,
    receive_key: ReceiveKey,
    receive_private_key: ReceivePrivateKey,
}

impl PrivateKeys for Keys {
    fn receive_key(&self, id: &[u8; 32]) -> Option<(&ReceiveKey, &ReceivePrivateKey)> {
        (&self.receive_key.id().unwrap() == id).then_some((&self.receive_key, &self.receive_private_key))
    }

    fn setup_key(&self, id: &[u8; 32]) -> Option<(&SetupKey, &SetupPrivateKey)> {
        (&self.setup_key.id().unwrap() == id).then_some((&self.setup_key, &self.setup_private_key))
    }
}

/// One device of one account, with everything the tests need to reach it.
struct Party {
    peer: Peer,
    identity: signature::PrivateKey,
    identity_public_key: Vec<u8>,
    identity_key_id: [u8; 32],
    keys: Keys,
    device: Device,
    store_file: PathBuf,
}

fn open_device(file: &Path, peer: &Peer, known_generation: u64, seed: u64) -> Device {
    let store = Store::open(file, &STORAGE_KEY, known_generation, random(seed)).unwrap();
    Device::open(store, &peer.account_id, &peer.device_id, random(seed + 1))
}

fn party(directory: &Directory, tag: u8) -> Party {
    let peer = Peer { account_id: vec![tag; 16], device_id: [tag ^ 0xf0; 16] };
    let identity = signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) };
    let identity_public_key = signature::public_key(&identity).unwrap();
    let identity_key_id = signature::identity_key_id(&identity_public_key).unwrap();
    let owner = |days| Owner { account_id: peer.account_id.clone(), device_id: peer.device_id, serial: 1, not_before: NOW - DAY, not_after: NOW - DAY + days * DAY };
    let setup_private_key = SetupPrivateKey { x25519: Zeroizing::new([tag ^ 1; 32]), ml_kem: Zeroizing::new([tag ^ 2; 64]), frodo: Zeroizing::new([tag ^ 3; 112]) };
    let receive_private_key = ReceivePrivateKey { x25519: Zeroizing::new([tag ^ 4; 32]), ml_kem: Zeroizing::new([tag ^ 5; 64]) };
    let keys = Keys { setup_key: setup_private_key.public(owner(90)).unwrap(), receive_key: receive_private_key.public(owner(14)).unwrap(), setup_private_key, receive_private_key };
    let store_file = directory.0.join(format!("{tag}.db"));
    let mut device = open_device(&store_file, &peer, 0, u64::from(tag) * 100);
    device.set_history(&Keyring::new(&peer.account_id, 1, Zeroizing::new([tag ^ 6; 32]))).unwrap();
    Party { peer, identity, identity_public_key, identity_key_id, keys, device, store_file }
}

/// `from` creates a sending session to `to`.
fn connect(from: &mut Party, to: &Party, seed: u8) {
    let claims = Claims { sender_account_id: from.peer.account_id.clone(), sender_device_id: from.peer.device_id, sender_era: 1, sender_seq: 1, sender_head: [3; 32], recipient_era: 1, recipient_seq: 1, recipient_head: [4; 32] };
    let recipient = setup::Device { account_id: &to.peer.account_id, device_id: &to.peer.device_id, identity_key_id: &to.identity_key_id };
    let randomness = Randomness { ephemeral: Zeroizing::new([seed; 32]), ml_kem: Zeroizing::new([seed ^ 1; 32]), frodo: Zeroizing::new([seed ^ 2; 96]), nonce: [seed ^ 3; 12], signature: Zeroizing::new([seed ^ 4; 32]) };
    let sent = setup::send(&from.identity, &from.identity_public_key, &claims, &recipient, &to.keys.setup_key, Some(&to.keys.receive_key), NOW, b"", &randomness).unwrap();
    from.device.add_session(&to.peer, sent, to.keys.receive_key.id().unwrap(), NOW).unwrap();
}

/// What the receiving application does with a packet: accept the setup it carries, if any,
/// then open the packet.
fn deliver(to: &mut Party, from: &Party, message_id: &[u8; 16], content_hash: &[u8; 64], packet: &[u8]) -> Result<ecpqai_core::device::Incoming, Error> {
    let parsed = Packet::decode(packet)?;
    if let Some((header, sealed)) = parsed.setup {
        let own = Own {
            device: setup::Device { account_id: &to.peer.account_id, device_id: &to.peer.device_id, identity_key_id: &to.identity_key_id },
            setup_key: &to.keys.setup_key,
            setup_private_key: &to.keys.setup_private_key,
            receive_key: Some((&to.keys.receive_key, &to.keys.receive_private_key)),
        };
        let accepted = setup::receive(header, sealed, &own, NOW, b"")?.verify(&from.identity_public_key)?;
        // A setup that was accepted before is refused; the packet may still open.
        let _ = to.device.accept_setup(&from.peer, &accepted, NOW);
    }
    to.device.receive(&Delivery { from: &from.peer, conversation_id: &CONVERSATION, message_id, content_hash, packet }, &to.keys, NOW)
}

fn text(body: &[u8]) -> Content {
    Content { content_type: 1, sent_at: NOW, body: body.to_vec() }
}

fn message_id(object: &[u8]) -> [u8; 16] {
    // version, suite, length-prefixed conversation identifier, then the message identifier.
    object[3 + 4 + 16..3 + 4 + 32].try_into().unwrap()
}

#[test]
fn a_message_travels_and_stays_readable_from_history() {
    let directory = Directory::new("travel");
    let (mut alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    connect(&mut alice, &bob, 10);

    let sent = alice.device.send(&CONVERSATION, message::KEPT, &text(b"hello"), std::slice::from_ref(&bob.peer), &[]).unwrap();
    assert_eq!((sent.packets.len(), sent.missing.len()), (1, 0));
    assert_eq!(sent.generation, alice.device.generation());
    let id = message_id(&sent.object.bytes);
    let incoming = deliver(&mut bob, &alice, &id, &sent.object.content_hash, &sent.packets[0].1).unwrap();
    assert!(incoming.new);

    let read = bob.device.read(&sent.object.bytes, &CONVERSATION, &id, &alice.peer).unwrap();
    assert_eq!(read.body, b"hello");
    // Each account has its own capsule and reads the object again with it.
    let (alice_capsule, bob_capsule) = (sent.capsule.unwrap(), incoming.capsule.unwrap());
    assert_ne!(alice_capsule, bob_capsule);
    bob.device.forget(&CONVERSATION, &id, &alice.peer).unwrap();
    assert_eq!(bob.device.read(&sent.object.bytes, &CONVERSATION, &id, &alice.peer).err(), Some(Error::State));
    assert_eq!(bob.device.read_history(&sent.object.bytes, &bob_capsule, &CONVERSATION, &id, &alice.peer).unwrap().body, b"hello");
    assert_eq!(alice.device.read_history(&sent.object.bytes, &alice_capsule, &CONVERSATION, &id, &alice.peer).unwrap().body, b"hello");
    // A capsule of another account opens nothing.
    assert_eq!(bob.device.read_history(&sent.object.bytes, &alice_capsule, &CONVERSATION, &id, &alice.peer).err(), Some(Error::Rejected));
}

#[test]
fn a_repeated_delivery_is_acknowledged_again_without_processing() {
    let directory = Directory::new("repeat");
    let (mut alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    connect(&mut alice, &bob, 10);
    let sent = alice.device.send(&CONVERSATION, message::KEPT, &text(b"once"), std::slice::from_ref(&bob.peer), &[]).unwrap();
    let id = message_id(&sent.object.bytes);
    let first = deliver(&mut bob, &alice, &id, &sent.object.content_hash, &sent.packets[0].1).unwrap();
    let generation = bob.device.generation();
    let again = deliver(&mut bob, &alice, &id, &sent.object.content_hash, &sent.packets[0].1).unwrap();
    assert!(!again.new);
    assert_eq!(again.capsule, first.capsule);
    assert_eq!(bob.device.generation(), generation);
    // The same message identifier with another object is refused.
    assert_eq!(deliver(&mut bob, &alice, &id, &[9; 64], &sent.packets[0].1).err(), Some(Error::Rejected));
}

#[test]
fn content_that_is_not_kept_gets_no_capsule() {
    let directory = Directory::new("not-kept");
    let (mut alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    connect(&mut alice, &bob, 10);
    let sent = alice.device.send(&CONVERSATION, message::NOT_KEPT, &text(b"view once"), std::slice::from_ref(&bob.peer), &[]).unwrap();
    assert!(sent.capsule.is_none());
    let id = message_id(&sent.object.bytes);
    let incoming = deliver(&mut bob, &alice, &id, &sent.object.content_hash, &sent.packets[0].1).unwrap();
    assert!(incoming.capsule.is_none());
    assert_eq!(bob.device.read(&sent.object.bytes, &CONVERSATION, &id, &alice.peer).unwrap().body, b"view once");
}

#[test]
fn recipients_without_a_session_get_their_packets_later() {
    let directory = Directory::new("later");
    let (mut alice, mut bob, mut carol) = (party(&directory, 1), party(&directory, 2), party(&directory, 3));
    connect(&mut alice, &bob, 10);
    let recipients = [bob.peer.clone(), carol.peer.clone()];
    let sent = alice.device.send(&CONVERSATION, message::KEPT, &text(b"to both"), &recipients, &[]).unwrap();
    assert_eq!(sent.packets.len(), 1);
    assert_eq!(sent.missing, vec![carol.peer.clone()]);
    let id = message_id(&sent.object.bytes);
    deliver(&mut bob, &alice, &id, &sent.object.content_hash, &sent.packets[0].1).unwrap();

    connect(&mut alice, &carol, 20);
    let (packets, _) = alice.device.send_remaining(&CONVERSATION, &id, std::slice::from_ref(&carol.peer)).unwrap();
    deliver(&mut carol, &alice, &id, &sent.object.content_hash, &packets[0].1).unwrap();
    assert_eq!(carol.device.read(&sent.object.bytes, &CONVERSATION, &id, &alice.peer).unwrap().body, b"to both");
}

#[test]
fn steps_and_reordering_work_through_the_store() {
    let directory = Directory::new("steps");
    let (mut alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    connect(&mut alice, &bob, 10);
    let to_bob = &[bob.peer.clone()][..];
    let first = alice.device.send(&CONVERSATION, message::KEPT, &text(b"1"), to_bob, &[]).unwrap();
    deliver(&mut bob, &alice, &message_id(&first.object.bytes), &first.object.content_hash, &first.packets[0].1).unwrap();

    let receive_key_id = bob.keys.receive_key.id().unwrap();
    // No step while the setup has not been accepted by the service.
    assert!(!alice.device.step_due(&bob.peer, &[0; 32], NOW).unwrap());
    alice.device.accepted(&bob.peer, 0).unwrap();
    assert!(!alice.device.step_due(&bob.peer, &receive_key_id, NOW).unwrap());
    assert!(alice.device.step_due(&bob.peer, &receive_key_id, NOW + 8 * DAY).unwrap());
    alice.device.step(&bob.peer, &bob.keys.receive_key, None, NOW).unwrap();

    let second = alice.device.send(&CONVERSATION, message::KEPT, &text(b"2"), to_bob, &[]).unwrap();
    alice.device.accepted(&bob.peer, 1).unwrap();
    let third = alice.device.send(&CONVERSATION, message::KEPT, &text(b"3"), to_bob, &[]).unwrap();
    assert!(second.packets[0].1.len() > 1637 && third.packets[0].1.len() == 79);

    // The third arrives before the second, which carries the step: it waits, once.
    let third_id = message_id(&third.object.bytes);
    for _ in 0..2 {
        assert_eq!(deliver(&mut bob, &alice, &third_id, &third.object.content_hash, &third.packets[0].1).err(), Some(Error::Waiting));
    }
    deliver(&mut bob, &alice, &message_id(&second.object.bytes), &second.object.content_hash, &second.packets[0].1).unwrap();
    let sid = Packet::decode(&third.packets[0].1).unwrap().sid;
    let opened = bob.device.retry(&alice.peer, &sid, &bob.keys, NOW).unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].1, third_id);
    assert_eq!(bob.device.read(&third.object.bytes, &CONVERSATION, &third_id, &alice.peer).unwrap().body, b"3");
    assert!(bob.device.retry(&alice.peer, &sid, &bob.keys, NOW).unwrap().is_empty());
}

#[test]
fn a_setup_is_accepted_once() {
    let directory = Directory::new("replay");
    let (mut alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    connect(&mut alice, &bob, 10);
    let sent = alice.device.send(&CONVERSATION, message::KEPT, &text(b"1"), std::slice::from_ref(&bob.peer), &[]).unwrap();
    let parsed = Packet::decode(&sent.packets[0].1).unwrap();
    let (header, sealed) = parsed.setup.unwrap();
    let own = Own {
        device: setup::Device { account_id: &bob.peer.account_id, device_id: &bob.peer.device_id, identity_key_id: &bob.identity_key_id },
        setup_key: &bob.keys.setup_key,
        setup_private_key: &bob.keys.setup_private_key,
        receive_key: Some((&bob.keys.receive_key, &bob.keys.receive_private_key)),
    };
    let accepted = setup::receive(header, sealed, &own, NOW, b"").unwrap().verify(&alice.identity_public_key).unwrap();
    bob.device.accept_setup(&alice.peer, &accepted, NOW).unwrap();
    assert_eq!(bob.device.accept_setup(&alice.peer, &accepted, NOW).err(), Some(Error::Rejected));
    // Nor under the name of another device.
    let other = Peer { account_id: vec![9; 16], device_id: [9; 16] };
    assert_eq!(bob.device.accept_setup(&other, &accepted, NOW).err(), Some(Error::Rejected));
}

#[test]
fn a_restored_store_sends_nothing_on_its_sessions() {
    let directory = Directory::new("restore");
    let (mut alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    connect(&mut alice, &bob, 10);
    let to_bob = &[bob.peer.clone()][..];
    let first = alice.device.send(&CONVERSATION, message::KEPT, &text(b"1"), to_bob, &[]).unwrap();
    deliver(&mut bob, &alice, &message_id(&first.object.bytes), &first.object.content_hash, &first.packets[0].1).unwrap();

    // A copy is taken here; the device goes on and notes its generation outside the store.
    let (file, peer) = (alice.store_file.clone(), alice.peer.clone());
    let copy = directory.0.join("copy.db");
    drop(alice.device);
    std::fs::copy(&file, &copy).unwrap();
    alice.device = open_device(&file, &peer, first.generation, 500);
    let second = alice.device.send(&CONVERSATION, message::KEPT, &text(b"2"), to_bob, &[]).unwrap();
    let known_generation = second.generation;

    // The copy comes back.
    let mut restored = open_device(&copy, &peer, known_generation, 600);
    assert!(restored.restored());
    assert_eq!(restored.send(&CONVERSATION, message::KEPT, &text(b"3"), to_bob, &[]).err(), Some(Error::State));
    assert_eq!(restored.step(&bob.peer, &bob.keys.receive_key, None, NOW).err(), Some(Error::State));
    // History is still readable: the keys are the same.
    let id = message_id(&first.object.bytes);
    assert!(restored.read_history(&first.object.bytes, &first.capsule.unwrap(), &CONVERSATION, &id, &peer).is_ok());

    assert_eq!(restored.recover_from_restore().unwrap(), vec![bob.peer.clone()]);
    assert!(!restored.restored());
    assert!(!restored.has_session(&bob.peer).unwrap());
    let later = restored.send(&CONVERSATION, message::KEPT, &text(b"3"), to_bob, &[]).unwrap();
    assert_eq!((later.packets.len(), later.missing.len()), (0, 1));
}

/// A packet for a session the device has never seen, without a setup: anyone can make one.
fn unknown_packet(sid: u8, n: u32, body: usize) -> Vec<u8> {
    let mut packet = vec![0x10];
    packet.extend_from_slice(&[sid; 8]);
    packet.extend_from_slice(&0u32.to_be_bytes());
    packet.extend_from_slice(&n.to_be_bytes());
    packet.extend_from_slice(&[0; 12]);
    packet.extend(std::iter::repeat_n(0xaa, body));
    packet
}

fn hold(to: &mut Party, from: &Peer, sid: u8, n: u32, body: usize, now: u64) -> Option<Error> {
    let packet = unknown_packet(sid, n, body);
    let message_id = [(n % 251) as u8, sid, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    to.device.receive(&Delivery { from, conversation_id: &CONVERSATION, message_id: &message_id, content_hash: &[0; 64], packet: &packet }, &to.keys, now).err()
}

#[test]
fn packets_kept_waiting_are_limited_per_sender_device() {
    let directory = Directory::new("waiting-limits");
    let (alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    let other = Peer { account_id: alice.peer.account_id.clone(), device_id: [0x33; 16] };

    // Packets of four sessions of one device wait; a fifth session is refused, as the
    // receiver keeps at most four sessions per sender device (section 7.8).
    for sid in 1..=4 {
        assert_eq!(hold(&mut bob, &alice.peer, sid, 0, 32, NOW), Some(Error::Waiting));
    }
    assert_eq!(hold(&mut bob, &alice.peer, 5, 0, 32, NOW), Some(Error::Rejected));
    // A session that already waits takes packets up to its own limit.
    for n in 1..64 {
        assert_eq!(hold(&mut bob, &alice.peer, 1, n, 32, NOW), Some(Error::Waiting));
    }
    assert_eq!(hold(&mut bob, &alice.peer, 1, 64, 32, NOW), Some(Error::Rejected));

    // Another device has room of its own. A packet too large to be kept is refused before
    // it is stored, and the session still takes packets afterwards.
    assert_eq!(hold(&mut bob, &other, 6, 0, 1 << 16, NOW), Some(Error::Rejected));
    assert_eq!(hold(&mut bob, &other, 6, 1, 32, NOW), Some(Error::Waiting));

    // When the packets have expired, their sessions make room again.
    assert_eq!(hold(&mut bob, &alice.peer, 5, 0, 32, NOW + WAITING_LIFETIME), Some(Error::Waiting));

    // Forgetting the messages empties the waiting room entirely.
    bob.device.forget_messages().unwrap();
    for sid in 11..=14 {
        assert_eq!(hold(&mut bob, &alice.peer, sid, 0, 32, NOW), Some(Error::Waiting));
    }
    assert_eq!(hold(&mut bob, &alice.peer, 15, 0, 32, NOW), Some(Error::Rejected));

    // Dropping the peer takes its waiting packets too, sessions it never set up included.
    bob.device.drop_peer(&alice.peer).unwrap();
    assert_eq!(hold(&mut bob, &alice.peer, 15, 0, 32, NOW), Some(Error::Waiting));
}

#[test]
fn a_short_session_identifier_is_an_input_error() {
    let directory = Directory::new("short-sid");
    let (alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    // The identifier comes from the application; a short one is an input error, not a panic.
    assert_eq!(bob.device.has_receiver(&alice.peer, &[1; 7]).err(), Some(Error::Input));
    assert_eq!(bob.device.retry(&alice.peer, &[1; 7], &bob.keys, NOW).err(), Some(Error::Input));
    assert_eq!(bob.device.waiting_setups(&alice.peer, &[1; 7]).err(), Some(Error::Input));
}

#[test]
fn the_sessions_with_waiting_packets_are_listed_until_they_expire() {
    let directory = Directory::new("waiting-sessions");
    let (alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    assert!(bob.device.waiting_sessions(&alice.peer, NOW).unwrap().is_empty());
    hold(&mut bob, &alice.peer, 1, 0, 32, NOW);
    hold(&mut bob, &alice.peer, 2, 0, 32, NOW + 1);
    assert_eq!(bob.device.waiting_sessions(&alice.peer, NOW + 1).unwrap(), vec![[1; 8], [2; 8]]);
    assert!(bob.device.waiting_sessions(&bob.peer, NOW + 1).unwrap().is_empty());
    assert_eq!(bob.device.waiting_sessions(&alice.peer, NOW + WAITING_LIFETIME).unwrap(), vec![[2; 8]]);
}

#[test]
fn a_retried_packet_keeps_its_age_and_expires_on_time() {
    let directory = Directory::new("waiting-age");
    let (alice, mut bob) = (party(&directory, 1), party(&directory, 2));
    assert_eq!(hold(&mut bob, &alice.peer, 1, 0, 32, NOW), Some(Error::Waiting));
    // Retried just before it expires, it still cannot open and is kept with its first time.
    assert!(bob.device.retry(&alice.peer, &[1; 8], &bob.keys, NOW + WAITING_LIFETIME - 1).unwrap().is_empty());
    assert_eq!(bob.device.waiting_sessions(&alice.peer, NOW + WAITING_LIFETIME - 1).unwrap(), vec![[1; 8]]);
    assert!(bob.device.waiting_sessions(&alice.peer, NOW + WAITING_LIFETIME).unwrap().is_empty());
    // Retried after it expired, it is dropped.
    assert!(bob.device.retry(&alice.peer, &[1; 8], &bob.keys, NOW + WAITING_LIFETIME).unwrap().is_empty());
    assert!(bob.device.waiting_sessions(&alice.peer, NOW).unwrap().is_empty());
}
