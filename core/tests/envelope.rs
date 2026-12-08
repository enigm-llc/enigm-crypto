//! One-shot envelopes: a payload to a published key, with a verified sender.

use ecpqai_core::envelope::{self, Recipient};
use ecpqai_core::keys::{Owner, SetupKey, SetupPrivateKey};
use ecpqai_core::setup::{self, Claims, Device, Own, Randomness};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;
const CONTEXT: &[u8] = b"enigm profile key grant v1";

struct Party {
    identity: signature::PrivateKey,
    public_key: Vec<u8>,
    key: SetupKey,
    private: SetupPrivateKey,
    key_signature: Vec<u8>,
}

fn party(tag: u8) -> Party {
    let identity = signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) };
    let public_key = signature::public_key(&identity).unwrap();
    let private = SetupPrivateKey { x25519: Zeroizing::new([tag ^ 1; 32]), ml_kem: Zeroizing::new([tag ^ 2; 64]), frodo: Zeroizing::new([tag ^ 3; 112]) };
    let key = private.public(Owner { account_id: vec![tag; 16], device_id: [tag; 16], serial: 1, not_before: NOW - DAY, not_after: NOW + DAY }).unwrap();
    let key_signature = key.sign(&identity, &public_key, &[9; 32]).unwrap();
    Party { identity, public_key, key, private, key_signature }
}

fn randomness() -> Randomness {
    Randomness { ephemeral: Zeroizing::new([41; 32]), ml_kem: Zeroizing::new([42; 32]), frodo: Zeroizing::new([43; 96]), nonce: [44; 12], signature: Zeroizing::new([45; 32]) }
}

fn sealed(from: &Party, to: &Party, payload: &[u8]) -> Vec<u8> {
    let recipient = Recipient { identity_public_key: &to.public_key, key: &to.key, key_signature: &to.key_signature };
    envelope::seal(&from.identity, &from.public_key, &recipient, CONTEXT, payload, NOW, &randomness()).unwrap()
}

#[test]
fn the_payload_arrives_with_a_verified_sender() {
    let (alice, bob) = (party(1), party(2));
    let envelope = sealed(&alice, &bob, b"a profile key");
    let opened = envelope::open(&envelope, &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW).unwrap();
    assert_eq!(opened.sender_identity_key_id, signature::identity_key_id(&alice.public_key).unwrap());
    assert_eq!(opened.verify(&alice.public_key).unwrap().to_vec(), b"a profile key");

    // An empty payload is allowed; a payload over the limit is not.
    let empty = sealed(&alice, &bob, b"");
    assert!(envelope::open(&empty, &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW).unwrap().verify(&alice.public_key).unwrap().is_empty());
    let recipient = Recipient { identity_public_key: &bob.public_key, key: &bob.key, key_signature: &bob.key_signature };
    assert_eq!(envelope::seal(&alice.identity, &alice.public_key, &recipient, CONTEXT, &vec![0; envelope::PAYLOAD_MAX + 1], NOW, &randomness()).err(), Some(Error::Input));
}

#[test]
fn the_sender_cannot_be_someone_else() {
    let (alice, bob, mallory) = (party(1), party(2), party(3));
    let envelope = sealed(&alice, &bob, b"payload");
    let open = || envelope::open(&envelope, &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW).unwrap();
    assert_eq!(open().verify(&mallory.public_key).err(), Some(Error::Rejected));
    assert_eq!(open().verify(&bob.public_key).err(), Some(Error::Rejected));
    assert!(open().verify(&alice.public_key).is_ok());
}

#[test]
fn the_context_and_the_recipient_are_bound() {
    let (alice, bob, carol) = (party(1), party(2), party(4));
    let envelope = sealed(&alice, &bob, b"payload");
    // Another purpose, another identity for the same key, another key.
    assert_eq!(envelope::open(&envelope, &bob.public_key, &bob.key, &bob.private, b"another purpose", NOW).err(), Some(Error::Rejected));
    assert_eq!(envelope::open(&envelope, &carol.public_key, &bob.key, &bob.private, CONTEXT, NOW).err(), Some(Error::Rejected));
    assert_eq!(envelope::open(&envelope, &carol.public_key, &carol.key, &carol.private, CONTEXT, NOW).err(), Some(Error::Input));
    // Created in the receiver's future.
    assert_eq!(envelope::open(&envelope, &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW - 10 * 60 * 1000).err(), Some(Error::Input));
    for offset in [40usize, 200, 5000, envelope.len() - 5000, envelope.len() - 1] {
        let mut altered = envelope.clone();
        altered[offset] ^= 1;
        assert!(envelope::open(&altered, &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW).is_err(), "offset {offset}");
    }
    assert_eq!(envelope::open(&envelope[..100], &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW).err(), Some(Error::Input));
}

#[test]
fn the_key_must_be_signed_by_the_expected_identity() {
    let (alice, bob, mallory) = (party(1), party(2), party(3));
    // The service hands out a key of its own under Bob's name.
    let recipient = Recipient { identity_public_key: &bob.public_key, key: &mallory.key, key_signature: &mallory.key_signature };
    assert_eq!(envelope::seal(&alice.identity, &alice.public_key, &recipient, CONTEXT, b"x", NOW, &randomness()).err(), Some(Error::Rejected));
    let recipient = Recipient { identity_public_key: &bob.public_key, key: &bob.key, key_signature: &bob.key_signature };
    assert_eq!(envelope::seal(&alice.identity, &alice.public_key, &recipient, CONTEXT, b"x", NOW + 2 * DAY, &randomness()).err(), Some(Error::Rejected));
}

#[test]
fn an_envelope_is_not_a_setup_and_a_setup_is_not_an_envelope() {
    let (alice, bob) = (party(1), party(2));
    let envelope = sealed(&alice, &bob, b"payload");
    let identity_key_id = signature::identity_key_id(&bob.public_key).unwrap();
    let own = Own { device: Device { account_id: &bob.key.owner.account_id, device_id: &bob.key.owner.device_id, identity_key_id: &identity_key_id }, setup_key: &bob.key, setup_private_key: &bob.private, receive_key: None };
    assert_eq!(setup::receive(&envelope[..setup::HEADER], &envelope[setup::HEADER..], &own, NOW, b"").err(), Some(Error::Rejected));

    let claims = Claims { sender_account_id: vec![1; 16], sender_device_id: [1; 16], sender_era: 0, sender_seq: 0, sender_head: [0; 32], recipient_era: 0, recipient_seq: 0, recipient_head: [0; 32] };
    let sent = setup::send(&alice.identity, &alice.public_key, &claims, &own.device, &bob.key, None, NOW, b"", &randomness()).unwrap();
    let as_envelope = [sent.header, sent.sealed].concat();
    assert_eq!(envelope::open(&as_envelope, &bob.public_key, &bob.key, &bob.private, CONTEXT, NOW).err(), Some(Error::Rejected));
}
