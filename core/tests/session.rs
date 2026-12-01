//! A session between two devices: setup, packets, steps, loss and reordering.

use ecpqai_core::keys::{Owner, ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey};
use ecpqai_core::packet::{self, Packet, State};
use ecpqai_core::receiving::{PrivateKeys, Receiver, STORED_KEYS};
use ecpqai_core::sending::{Outgoing, Sender, StepRandomness, STEP_INTERVAL};
use ecpqai_core::setup::{self, Claims, Device, Own, Randomness};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;
const BOB_DEVICE: [u8; 16] = [0x2f; 16];
const HASH: [u8; 64] = [0x77; 64];

struct Bob {
    setup_key: SetupKey,
    setup_private_key: SetupPrivateKey,
    receive_keys: Vec<(ReceiveKey, ReceivePrivateKey)>,
}

impl PrivateKeys for Bob {
    fn receive_key(&self, id: &[u8; 32]) -> Option<(&ReceiveKey, &ReceivePrivateKey)> {
        self.receive_keys.iter().find(|(key, _)| &key.id().unwrap() == id).map(|(key, private)| (key, private))
    }

    fn setup_key(&self, id: &[u8; 32]) -> Option<(&SetupKey, &SetupPrivateKey)> {
        (&self.setup_key.id().unwrap() == id).then_some((&self.setup_key, &self.setup_private_key))
    }
}

fn owner(serial: u32, days: u64) -> Owner {
    Owner { account_id: vec![2; 20], device_id: BOB_DEVICE, serial, not_before: NOW - DAY, not_after: NOW - DAY + days * DAY }
}

fn receive_key(serial: u32) -> (ReceiveKey, ReceivePrivateKey) {
    let private = ReceivePrivateKey { x25519: Zeroizing::new([serial as u8 + 60; 32]), ml_kem: Zeroizing::new([serial as u8 + 80; 64]) };
    (private.public(owner(serial, 14)).unwrap(), private)
}

fn step_randomness(tag: u8) -> StepRandomness {
    StepRandomness { ephemeral: Zeroizing::new([tag; 32]), ml_kem: Zeroizing::new([tag + 1; 32]), frodo: Zeroizing::new([tag + 2; 96]) }
}

/// A session after setup: Alice's sender, Bob's receiver and Bob's keys.
fn session() -> (Sender, Receiver, Bob, Vec<u8>) {
    let identity = signature::PrivateKey { ed25519: Zeroizing::new([1; 32]), ml_dsa: Zeroizing::new([2; 32]) };
    let identity_public_key = signature::public_key(&identity).unwrap();
    let bob_identity_key_id = [9; 32];
    let setup_private_key = SetupPrivateKey { x25519: Zeroizing::new([21; 32]), ml_kem: Zeroizing::new([22; 64]), frodo: Zeroizing::new([23; 112]) };
    let bob = Bob { setup_key: setup_private_key.public(owner(1, 90)).unwrap(), setup_private_key, receive_keys: vec![receive_key(1)] };
    let claims = Claims { sender_account_id: vec![1; 20], sender_device_id: [0x1f; 16], sender_era: 1, sender_seq: 1, sender_head: [3; 32], recipient_era: 1, recipient_seq: 1, recipient_head: [4; 32] };
    let device = Device { account_id: &bob.setup_key.owner.account_id, device_id: &BOB_DEVICE, identity_key_id: &bob_identity_key_id };
    let randomness = Randomness { ephemeral: Zeroizing::new([41; 32]), ml_kem: Zeroizing::new([42; 32]), frodo: Zeroizing::new([43; 96]), nonce: [44; 12], signature: Zeroizing::new([45; 32]) };
    let sent = setup::send(&identity, &identity_public_key, &claims, &device, &bob.setup_key, Some(&bob.receive_keys[0].0), NOW, b"", &randomness).unwrap();
    let receive_key_id = bob.receive_keys[0].0.id().unwrap();

    let mut sender = Sender::new(sent, receive_key_id, NOW, 50).unwrap();
    let first = send(&mut sender, b"first");
    let parsed = Packet::decode(&first).unwrap();
    let (header, sealed) = parsed.setup.unwrap();
    let own = Own { device, setup_key: &bob.setup_key, setup_private_key: &bob.setup_private_key, receive_key: Some((&bob.receive_keys[0].0, &bob.receive_keys[0].1)) };
    let accepted = setup::receive(header, sealed, &own, NOW, b"").unwrap().verify(&identity_public_key).unwrap();
    let receiver = Receiver::new(&accepted);
    (sender, receiver, bob, first)
}

fn send(sender: &mut Sender, data: &[u8]) -> Vec<u8> {
    sender.packet(&Outgoing { content_hash: Some(&HASH), recipient_device_id: &BOB_DEVICE, state: None, payload_type: packet::PAYLOAD_CONTROL, data, nonce: [sender.n as u8; 12] }).unwrap()
}

fn open(receiver: &mut Receiver, bob: &Bob, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let parsed = Packet::decode(bytes)?;
    receiver.receive(&parsed, Some(&HASH), &BOB_DEVICE, bob, NOW).map(|received| received.data.to_vec())
}

#[test]
fn packets_arrive_in_order_and_out_of_order() {
    let (mut sender, mut receiver, bob, first) = session();
    assert_eq!(open(&mut receiver, &bob, &first).unwrap(), b"first");
    sender.accepted(0);

    let packets: Vec<_> = (0..5u8).map(|i| send(&mut sender, &[i])).collect();
    for index in [2usize, 0, 4, 1, 3] {
        assert_eq!(open(&mut receiver, &bob, &packets[index]).unwrap(), [index as u8]);
    }
    assert!(receiver.stored.is_empty());
    // Each key opens one packet, once.
    for packet in &packets {
        assert_eq!(open(&mut receiver, &bob, packet), Err(Error::Rejected));
    }
    assert_eq!(open(&mut receiver, &bob, &first), Err(Error::Rejected));
}

#[test]
fn sizes_match_the_specification() {
    let (mut sender, mut receiver, bob, first) = session();
    let content_key = [0u8; 33];
    let plain = |sender: &mut Sender, state: Option<&State>| {
        sender.packet(&Outgoing { content_hash: Some(&HASH), recipient_device_id: &BOB_DEVICE, state, payload_type: packet::PAYLOAD_CONTENT_KEY, data: &content_key, nonce: [1; 12] }).unwrap().len()
    };
    // The setup travels again until the service has accepted a packet; the payload is 28 bytes longer.
    assert_eq!(plain(&mut sender, None), first.len() + 28);
    assert!(first.len() > 28_000 && first.len() < 28_400);
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    assert_eq!(plain(&mut sender, None), 79);
    let state = State { sender_era: 1, sender_seq: 1, sender_head: [1; 16], recipient_era: 1, recipient_seq: 1, recipient_head: [2; 16], sender_receive_key: [3; 8] };
    assert_eq!(plain(&mut sender, Some(&state)), 79 + 56);

    sender.step(&bob.receive_keys[0].0, None, &step_randomness(100), NOW, 45).unwrap();
    assert_eq!(plain(&mut sender, None), 79 + 1637);
    sender.accepted(1);
    sender.step(&bob.receive_keys[0].0, Some(&bob.setup_key), &step_randomness(110), NOW, 45).unwrap();
    assert_eq!(plain(&mut sender, None), 79 + 23365);
}

#[test]
fn a_step_starts_a_new_epoch() {
    let (mut sender, mut receiver, mut bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    // No step before the service has accepted the setup.
    assert_eq!(sender.step(&bob.receive_keys[0].0, None, &step_randomness(100), NOW, 50).err(), Some(Error::State));
    sender.accepted(0);

    let current = bob.receive_keys[0].0.id().unwrap();
    assert!(!sender.step_due(&current, NOW));
    assert!(sender.step_due(&current, NOW + STEP_INTERVAL));
    bob.receive_keys.push(receive_key(2));
    let newer = bob.receive_keys[1].0.id().unwrap();
    assert!(sender.step_due(&newer, NOW));

    let lost = send(&mut sender, b"late");
    let root_before = sender.root.to_vec();
    sender.step(&bob.receive_keys[1].0, None, &step_randomness(100), NOW, 47).unwrap();
    assert_ne!(sender.root.to_vec(), root_before);
    assert_eq!((sender.epoch, sender.n), (1, 0));
    assert!(!sender.step_due(&newer, NOW));

    // The step travels with every packet of the epoch until one is accepted.
    let a = send(&mut sender, b"a");
    let b = send(&mut sender, b"b");
    assert_eq!(sender.step(&bob.receive_keys[1].0, None, &step_randomness(120), NOW, 50).err(), Some(Error::State));
    sender.accepted(1);
    let c = send(&mut sender, b"c");
    assert!(a.len() > 1637 && b.len() > 1637 && c.len() < 100);

    // The second packet of the epoch arrives first and carries the step.
    let parsed = Packet::decode(&b).unwrap();
    let received = receiver.receive(&parsed, Some(&HASH), &BOB_DEVICE, &bob, NOW).unwrap();
    assert_eq!(received.data.to_vec(), b"b");
    assert_eq!(received.stepped_with, Some(newer));
    assert_eq!(receiver.epoch, 1);
    assert_eq!(receiver.root.to_vec(), sender.root.to_vec());
    assert_eq!(open(&mut receiver, &bob, &a).unwrap(), b"a");
    assert_eq!(open(&mut receiver, &bob, &c).unwrap(), b"c");
    // The packet of the previous epoch that was still on its way.
    assert_eq!(open(&mut receiver, &bob, &lost).unwrap(), b"late");
    assert!(receiver.stored.is_empty());
}

#[test]
fn a_deep_step_uses_the_setup_key() {
    let (mut sender, mut receiver, bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    sender.step(&bob.receive_keys[0].0, Some(&bob.setup_key), &step_randomness(100), NOW, 50).unwrap();
    let packet = send(&mut sender, b"deep");
    assert_eq!(open(&mut receiver, &bob, &packet).unwrap(), b"deep");
    assert_eq!(receiver.root.to_vec(), sender.root.to_vec());

    // The same step without the FrodoKEM secret gives another root.
    let (mut plain_sender, ..) = session();
    plain_sender.accepted(0);
    plain_sender.step(&bob.receive_keys[0].0, None, &step_randomness(100), NOW, 50).unwrap();
    assert_ne!(plain_sender.root.to_vec(), sender.root.to_vec());
}

#[test]
fn a_packet_from_an_epoch_out_of_reach_waits() {
    let (mut sender, mut receiver, bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    sender.step(&bob.receive_keys[0].0, None, &step_randomness(100), NOW, 50).unwrap();
    let with_step = send(&mut sender, b"one");
    sender.accepted(1);
    let without_step = send(&mut sender, b"two");
    sender.step(&bob.receive_keys[0].0, None, &step_randomness(110), NOW, 50).unwrap();
    let two_ahead = send(&mut sender, b"three");

    assert_eq!(open(&mut receiver, &bob, &without_step), Err(Error::Waiting));
    assert_eq!(open(&mut receiver, &bob, &two_ahead), Err(Error::Waiting));
    assert_eq!(receiver.epoch, 0);
    assert_eq!(open(&mut receiver, &bob, &with_step).unwrap(), b"one");
    assert_eq!(open(&mut receiver, &bob, &without_step).unwrap(), b"two");
    assert_eq!(open(&mut receiver, &bob, &two_ahead).unwrap(), b"three");
    assert_eq!(receiver.epoch, 2);
}

#[test]
fn a_failed_packet_changes_nothing() {
    let (mut sender, mut receiver, bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    sender.step(&bob.receive_keys[0].0, None, &step_randomness(100), NOW, 50).unwrap();
    let good = send(&mut sender, b"good");

    for offset in [0usize, 5, 12, 16, 30, 100, good.len() - 20, good.len() - 1] {
        let mut altered = good.clone();
        altered[offset] ^= 0x10;
        assert!(open(&mut receiver, &bob, &altered).is_err(), "offset {offset}");
        assert_eq!((receiver.epoch, receiver.next, receiver.stored.len()), (0, 1, 0));
    }
    // Bound to the message it came with, and to being attached at all.
    let parsed = Packet::decode(&good).unwrap();
    assert_eq!(receiver.receive(&parsed, Some(&[0x78; 64]), &BOB_DEVICE, &bob, NOW).err(), Some(Error::Rejected));
    assert_eq!(receiver.receive(&parsed, None, &BOB_DEVICE, &bob, NOW).err(), Some(Error::Rejected));
    // A step to a key the device no longer holds.
    let without_keys = Bob { setup_key: bob.setup_key.clone(), setup_private_key: SetupPrivateKey { x25519: Zeroizing::new([21; 32]), ml_kem: Zeroizing::new([22; 64]), frodo: Zeroizing::new([23; 112]) }, receive_keys: Vec::new() };
    assert_eq!(receiver.receive(&parsed, Some(&HASH), &BOB_DEVICE, &without_keys, NOW).err(), Some(Error::Rejected));
    assert_eq!(open(&mut receiver, &bob, &good).unwrap(), b"good");
}

#[test]
fn detached_packets_are_bound_to_the_device() {
    let (mut sender, mut receiver, bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    let detached = sender.packet(&Outgoing { content_hash: None, recipient_device_id: &BOB_DEVICE, state: None, payload_type: packet::PAYLOAD_NONE, data: &[], nonce: [5; 12] }).unwrap();
    let parsed = Packet::decode(&detached).unwrap();
    assert!(parsed.detached);
    assert_eq!(receiver.receive(&parsed, None, &[0x30; 16], &bob, NOW).err(), Some(Error::Rejected));
    assert_eq!(receiver.receive(&parsed, Some(&HASH), &BOB_DEVICE, &bob, NOW).err(), Some(Error::Rejected));
    let received = receiver.receive(&parsed, None, &BOB_DEVICE, &bob, NOW).unwrap();
    assert_eq!((received.payload_type, received.data.len()), (packet::PAYLOAD_NONE, 0));
}

#[test]
fn stored_keys_are_limited_and_expire() {
    let (mut sender, mut receiver, bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    send(&mut sender, b"early");
    for _ in 0..STORED_KEYS {
        send(&mut sender, b"lost");
    }
    let too_far = send(&mut sender, b"far");
    assert_eq!(open(&mut receiver, &bob, &too_far), Err(Error::Rejected));
    assert_eq!(receiver.next, 1);

    let (mut sender, mut receiver, bob, first) = session();
    open(&mut receiver, &bob, &first).unwrap();
    sender.accepted(0);
    let skipped = send(&mut sender, b"skipped");
    let next = send(&mut sender, b"next");
    assert_eq!(open(&mut receiver, &bob, &next).unwrap(), b"next");
    assert_eq!(receiver.stored.len(), 1);
    receiver.expire(NOW + 31 * DAY);
    assert!(receiver.stored.is_empty());
    assert_eq!(open(&mut receiver, &bob, &skipped), Err(Error::Rejected));
}

#[test]
fn state_survives_the_store() {
    let (mut sender, mut receiver, bob, first) = session();
    // With the setup still attached.
    sender = Sender::decode(&sender.encode()).unwrap();
    assert_eq!(open(&mut receiver, &bob, &first).unwrap(), b"first");
    sender.accepted(0);
    let skipped = send(&mut sender, b"skipped");
    let next = send(&mut sender, b"next");
    assert_eq!(open(&mut receiver, &bob, &next).unwrap(), b"next");

    // With a stored key on one side and a step in flight on the other.
    sender.step(&bob.receive_keys[0].0, None, &step_randomness(100), NOW, 50).unwrap();
    let record = sender.encode();
    let mut sender = Sender::decode(&record).unwrap();
    assert_eq!(sender.encode().to_vec(), record.to_vec());
    let record = receiver.encode();
    let mut receiver = Receiver::decode(&record).unwrap();
    assert_eq!(receiver.encode().to_vec(), record.to_vec());

    let stepped = send(&mut sender, b"stepped");
    assert_eq!(open(&mut receiver, &bob, &stepped).unwrap(), b"stepped");
    assert_eq!(open(&mut receiver, &bob, &skipped).unwrap(), b"skipped");

    let record = sender.encode();
    let mut longer = record.to_vec();
    longer.push(0);
    assert_eq!(Sender::decode(&longer).err(), Some(Error::Input));
    assert_eq!(Sender::decode(&record[..record.len() - 1]).err(), Some(Error::Input));
    let mut other_version = record.to_vec();
    other_version[0] = 2;
    assert_eq!(Sender::decode(&other_version).err(), Some(Error::Input));
    let record = receiver.encode();
    assert_eq!(Receiver::decode(&record[..record.len() - 1]).err(), Some(Error::Input));
}
