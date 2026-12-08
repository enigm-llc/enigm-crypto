//! Published keys and session setup between two devices.

use ecpqai_core::keys::{Owner, ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey};
use ecpqai_core::setup::{self, Claims, Device, Own, Randomness};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;

struct Party {
    account_id: Vec<u8>,
    device_id: [u8; 16],
    identity: signature::PrivateKey,
    identity_public_key: Vec<u8>,
    identity_key_id: [u8; 32],
}

fn party(tag: u8) -> Party {
    let identity = signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) };
    let identity_public_key = signature::public_key(&identity).unwrap();
    let identity_key_id = signature::identity_key_id(&identity_public_key).unwrap();
    Party { account_id: vec![tag; 20], device_id: [tag ^ 0x0f; 16], identity, identity_public_key, identity_key_id }
}

struct Published {
    setup_key: SetupKey,
    setup_private_key: SetupPrivateKey,
    receive_key: ReceiveKey,
    receive_private_key: ReceivePrivateKey,
}

fn publish(owner: &Party) -> Published {
    let setup_private_key = SetupPrivateKey { x25519: Zeroizing::new([21; 32]), ml_kem: Zeroizing::new([22; 64]), frodo: Zeroizing::new([23; 112]) };
    let receive_private_key = ReceivePrivateKey { x25519: Zeroizing::new([24; 32]), ml_kem: Zeroizing::new([25; 64]) };
    let validity = |days| Owner { account_id: owner.account_id.clone(), device_id: owner.device_id, serial: 7, not_before: NOW - DAY, not_after: NOW - DAY + days * DAY };
    Published {
        setup_key: setup_private_key.public(validity(90)).unwrap(),
        receive_key: receive_private_key.public(validity(14)).unwrap(),
        setup_private_key,
        receive_private_key,
    }
}

fn claims(sender: &Party) -> Claims {
    Claims {
        sender_account_id: sender.account_id.clone(),
        sender_device_id: sender.device_id,
        sender_era: 1,
        sender_seq: 4,
        sender_head: [31; 32],
        recipient_era: 2,
        recipient_seq: 9,
        recipient_head: [32; 32],
    }
}

fn randomness() -> Randomness {
    Randomness { ephemeral: Zeroizing::new([41; 32]), ml_kem: Zeroizing::new([42; 32]), frodo: Zeroizing::new([43; 96]), nonce: [44; 12], signature: Zeroizing::new([45; 32]) }
}

fn device(party: &Party) -> Device<'_> {
    Device { account_id: &party.account_id, device_id: &party.device_id, identity_key_id: &party.identity_key_id }
}

fn own<'a>(bob: &'a Party, keys: &'a Published, with_receive_key: bool) -> Own<'a> {
    Own {
        device: device(bob),
        setup_key: &keys.setup_key,
        setup_private_key: &keys.setup_private_key,
        receive_key: with_receive_key.then_some((&keys.receive_key, &keys.receive_private_key)),
    }
}

fn send(alice: &Party, bob: &Party, keys: &Published, with_receive_key: bool, psk: &[u8]) -> setup::Sent {
    setup::send(&alice.identity, &alice.identity_public_key, &claims(alice), &device(bob), &keys.setup_key, with_receive_key.then_some(&keys.receive_key), NOW, psk, &randomness()).unwrap()
}

#[test]
fn published_keys_round_trip_and_verify() {
    let bob = party(2);
    let keys = publish(&bob);

    let encoded = keys.receive_key.encode().unwrap();
    assert_eq!(ReceiveKey::decode(&encoded).unwrap(), keys.receive_key);
    let signed = keys.receive_key.sign(&bob.identity, &bob.identity_public_key, &[1; 32]).unwrap();
    assert!(keys.receive_key.verify(&bob.identity_public_key, &signed));
    assert!(!keys.receive_key.verify(&party(3).identity_public_key, &signed));

    let encoded = keys.setup_key.encode().unwrap();
    assert_eq!(SetupKey::decode(&encoded).unwrap(), keys.setup_key);
    let signed = keys.setup_key.sign(&bob.identity, &bob.identity_public_key, &[1; 32]).unwrap();
    assert!(keys.setup_key.verify(&bob.identity_public_key, &signed));
    // A signature made for one kind of key is not valid for the other.
    let mut as_receive = keys.receive_key.clone();
    as_receive.owner = keys.setup_key.owner.clone();
    assert!(!as_receive.verify(&bob.identity_public_key, &signed));

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(SetupKey::decode(&trailing).unwrap_err(), Error::Input);
    assert_eq!(SetupKey::decode(&encoded[..encoded.len() - 1]).unwrap_err(), Error::Input);
    let mut other_suite = encoded.clone();
    other_suite[1] = 2;
    assert_eq!(SetupKey::decode(&other_suite).unwrap_err(), Error::Input);

    let mut too_long = keys.receive_key.clone();
    too_long.owner.not_after += DAY;
    assert_eq!(too_long.encode().unwrap_err(), Error::Input);
}

#[test]
fn both_sides_derive_the_same_session() {
    let (alice, bob) = (party(1), party(2));
    let keys = publish(&bob);
    for with_receive_key in [true, false] {
        let sent = send(&alice, &bob, &keys, with_receive_key, b"");
        assert_eq!(sent.header.len(), setup::HEADER);
        let opened = setup::receive(&sent.header, &sent.sealed, &own(&bob, &keys, with_receive_key), NOW + 1000, b"").unwrap();
        assert_eq!(opened.claims, claims(&alice));
        let accepted = opened.verify(&alice.identity_public_key).unwrap();
        assert_eq!(accepted.sid, sent.sid);
        assert_eq!(accepted.transcript, sent.transcript);
        assert_eq!(accepted.root.to_vec(), sent.root.to_vec());
    }
    let with = send(&alice, &bob, &keys, true, b"");
    let without = send(&alice, &bob, &keys, false, b"");
    assert_ne!(with.root.to_vec(), without.root.to_vec());
}

#[test]
fn a_pre_shared_key_changes_the_root_and_is_required() {
    let (alice, bob) = (party(1), party(2));
    let keys = publish(&bob);
    let plain = send(&alice, &bob, &keys, true, b"");
    let sent = send(&alice, &bob, &keys, true, &[9; 32]);
    assert_ne!(plain.root.to_vec(), sent.root.to_vec());
    let receiver = own(&bob, &keys, true);
    let accepted = setup::receive(&sent.header, &sent.sealed, &receiver, NOW, &[9; 32]).unwrap().verify(&alice.identity_public_key).unwrap();
    assert_eq!(accepted.root.to_vec(), sent.root.to_vec());
    assert_eq!(setup::receive(&sent.header, &sent.sealed, &receiver, NOW, &[8; 32]).err(), Some(Error::Rejected));
    assert_eq!(setup::receive(&sent.header, &sent.sealed, &receiver, NOW, b"").err(), Some(Error::Input));
    assert_eq!(setup::receive(&plain.header, &plain.sealed, &receiver, NOW, &[9; 32]).err(), Some(Error::Input));
}

#[test]
fn the_sender_must_be_who_the_claims_name() {
    let (alice, bob, mallory) = (party(1), party(2), party(3));
    let keys = publish(&bob);
    let sent = send(&alice, &bob, &keys, true, b"");
    let opened = setup::receive(&sent.header, &sent.sealed, &own(&bob, &keys, true), NOW, b"").unwrap();
    assert_eq!(opened.verify(&mallory.identity_public_key).err(), Some(Error::Rejected));

    // Mallory signs with its own key but claims to be Alice.
    let forged = setup::send(&mallory.identity, &mallory.identity_public_key, &claims(&alice), &device(&bob), &keys.setup_key, Some(&keys.receive_key), NOW, b"", &randomness()).unwrap();
    let opened = setup::receive(&forged.header, &forged.sealed, &own(&bob, &keys, true), NOW, b"").unwrap();
    assert_eq!(opened.verify(&alice.identity_public_key).err(), Some(Error::Rejected));
}

#[test]
fn a_setup_is_bound_to_its_recipient() {
    let (alice, bob, carol) = (party(1), party(2), party(4));
    let keys = publish(&bob);
    let sent = send(&alice, &bob, &keys, true, b"");

    // Same keys, another identity: the transcript differs and nothing opens.
    let mut receiver = own(&bob, &keys, true);
    receiver.device.identity_key_id = &carol.identity_key_id;
    assert_eq!(setup::receive(&sent.header, &sent.sealed, &receiver, NOW, b"").err(), Some(Error::Rejected));

    // Keys published by another device are refused before any work is done.
    let carol_device = device(&carol);
    let result = setup::send(&alice.identity, &alice.identity_public_key, &claims(&alice), &carol_device, &keys.setup_key, None, NOW, b"", &randomness());
    assert_eq!(result.err(), Some(Error::Input));
}

#[test]
fn changed_bytes_are_rejected() {
    let (alice, bob) = (party(1), party(2));
    let keys = publish(&bob);
    let sent = send(&alice, &bob, &keys, true, b"");
    let receiver = own(&bob, &keys, true);
    // Ephemeral key, both ciphertexts, creation time and nonce: the keys no longer match.
    for offset in [3 + 64, 3 + 96, 3 + 96 + 1568, sent.header.len() - 14, sent.header.len() - 1] {
        let mut header = sent.header.clone();
        header[offset] ^= 1;
        assert_eq!(setup::receive(&header, &sent.sealed, &receiver, NOW, b"").err(), Some(Error::Rejected), "offset {offset}");
    }
    // Key identifiers and flags are refused before any key is used.
    for offset in [3, 3 + 32, sent.header.len() - 13] {
        let mut header = sent.header.clone();
        header[offset] ^= 2;
        assert_eq!(setup::receive(&header, &sent.sealed, &receiver, NOW, b"").err(), Some(Error::Input), "offset {offset}");
    }
    let mut sealed = sent.sealed.clone();
    sealed[10] ^= 1;
    assert_eq!(setup::receive(&sent.header, &sealed, &receiver, NOW, b"").err(), Some(Error::Rejected));
    assert_eq!(setup::receive(&sent.header[1..], &sent.sealed, &receiver, NOW, b"").err(), Some(Error::Input));
}

#[test]
fn time_is_checked() {
    let (alice, bob) = (party(1), party(2));
    let keys = publish(&bob);
    let sent = send(&alice, &bob, &keys, true, b"");
    let receiver = own(&bob, &keys, true);
    // Created in the receiver's future, beyond the tolerance.
    assert_eq!(setup::receive(&sent.header, &sent.sealed, &receiver, NOW - 6 * 60 * 1000, b"").err(), Some(Error::Input));
    assert!(setup::receive(&sent.header, &sent.sealed, &receiver, NOW - 4 * 60 * 1000, b"").is_ok());
    // The receive key has expired when the setup is created.
    let late = setup::send(&alice.identity, &alice.identity_public_key, &claims(&alice), &device(&bob), &keys.setup_key, Some(&keys.receive_key), NOW + 14 * DAY, b"", &randomness());
    assert_eq!(late.err(), Some(Error::Input));
}
