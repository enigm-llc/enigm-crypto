//! Adding a device: the scanned code, the two setups with its secret, and the digits.

use ecpqai_core::history::Keyring;
use ecpqai_core::keys::{Owner, SetupKey, SetupPrivateKey};
use ecpqai_core::linking::{digits, Control, LinkCode, CODE_LIFETIME};
use ecpqai_core::setup::{self, Claims, Device, Own, Randomness};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;
const ACCOUNT: [u8; 16] = [0xaa; 16];

struct Phone {
    device_id: [u8; 16],
    identity: signature::PrivateKey,
    identity_public_key: Vec<u8>,
    identity_key_id: [u8; 32],
    setup_key: SetupKey,
    setup_private_key: SetupPrivateKey,
}

fn phone(tag: u8) -> Phone {
    let identity = signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) };
    let identity_public_key = signature::public_key(&identity).unwrap();
    let identity_key_id = signature::identity_key_id(&identity_public_key).unwrap();
    let setup_private_key = SetupPrivateKey { x25519: Zeroizing::new([tag ^ 1; 32]), ml_kem: Zeroizing::new([tag ^ 2; 64]), frodo: Zeroizing::new([tag ^ 3; 112]) };
    let owner = Owner { account_id: ACCOUNT.to_vec(), device_id: [tag; 16], serial: 1, not_before: NOW - DAY, not_after: NOW + DAY };
    Phone { device_id: [tag; 16], identity, identity_public_key, identity_key_id, setup_key: setup_private_key.public(owner).unwrap(), setup_private_key }
}

fn send(from: &Phone, to: &Phone, psk: &[u8], seed: u8) -> setup::Sent {
    let claims = Claims { sender_account_id: ACCOUNT.to_vec(), sender_device_id: from.device_id, sender_era: 0, sender_seq: 0, sender_head: [1; 32], recipient_era: 0, recipient_seq: 0, recipient_head: [1; 32] };
    let device = Device { account_id: &ACCOUNT, device_id: &to.device_id, identity_key_id: &to.identity_key_id };
    let randomness = Randomness { ephemeral: Zeroizing::new([seed; 32]), ml_kem: Zeroizing::new([seed ^ 1; 32]), frodo: Zeroizing::new([seed ^ 2; 96]), nonce: [seed ^ 3; 12], signature: Zeroizing::new([seed ^ 4; 32]) };
    setup::send(&from.identity, &from.identity_public_key, &claims, &device, &to.setup_key, None, NOW, psk, &randomness).unwrap()
}

fn receive(to: &Phone, from: &Phone, sent: &setup::Sent, psk: &[u8]) -> Result<setup::Accepted, Error> {
    let own = Own { device: Device { account_id: &ACCOUNT, device_id: &to.device_id, identity_key_id: &to.identity_key_id }, setup_key: &to.setup_key, setup_private_key: &to.setup_private_key, receive_key: None };
    setup::receive(&sent.header, &sent.sealed, &own, NOW, psk)?.verify(&from.identity_public_key)
}

fn code(new: &Phone) -> LinkCode {
    LinkCode { account_id: ACCOUNT.to_vec(), device_id: new.device_id, identity_key_id: new.identity_key_id, secret: Zeroizing::new([0x5e; 32]), expires: NOW + CODE_LIFETIME }
}

#[test]
fn the_code_round_trips_and_expires() {
    let new = phone(2);
    let shown = code(&new).encode().unwrap();
    let scanned = LinkCode::decode(&shown, NOW + 60_000).unwrap();
    assert_eq!((scanned.device_id, scanned.identity_key_id, scanned.secret.to_vec()), (new.device_id, new.identity_key_id, vec![0x5e; 32]));
    assert_eq!(LinkCode::decode(&shown, NOW + CODE_LIFETIME + 1).err(), Some(Error::Rejected));
    // A code that claims a longer life than a code may have.
    assert_eq!(LinkCode::decode(&shown, NOW - 1).err(), Some(Error::Rejected));
    assert_eq!(LinkCode::decode(&shown[..shown.len() - 1], NOW).err(), Some(Error::Input));
}

#[test]
fn both_devices_show_the_same_digits_and_the_new_one_gets_the_history_key() {
    let (existing, new) = (phone(1), phone(2));
    let scanned = LinkCode::decode(&code(&new).encode().unwrap(), NOW).unwrap();
    // The existing device checks what the service gave it against the code.
    assert_eq!(signature::identity_key_id(&new.identity_public_key).unwrap(), scanned.identity_key_id);

    let offer = send(&existing, &new, &scanned.secret[..], 10);
    let offer_accepted = receive(&new, &existing, &offer, &[0x5e; 32]).unwrap();
    let accept = send(&new, &existing, &[0x5e; 32], 20);
    let accept_accepted = receive(&existing, &new, &accept, &scanned.secret[..]).unwrap();

    let reply = Control::LinkAccept { offer_transcript: offer_accepted.transcript };
    assert_eq!(Control::decode(&reply.encode()).unwrap(), reply);
    let shown_on_new = digits(&offer_accepted.transcript, &accept.transcript);
    let shown_on_existing = digits(&offer.transcript, &accept_accepted.transcript);
    assert_eq!(shown_on_new, shown_on_existing);
    assert!(shown_on_new < 1_000_000);

    // After the user confirms, the history key goes over the session made with the secret.
    let keyring = Keyring::new(&ACCOUNT, 4, Zeroizing::new([7; 32]));
    let received = Keyring::from_device_transfer(&ACCOUNT, &keyring.device_transfer().unwrap()).unwrap();
    assert_eq!(received.current_epoch(), 4);
}

#[test]
fn without_the_secret_no_offer_is_accepted() {
    let (existing, new, intruder) = (phone(1), phone(2), phone(3));
    // Someone who did not see the code sends an offer, with no secret or with a guess.
    for psk in [&b""[..], &[0x11; 32]] {
        let offer = send(&intruder, &new, psk, 10);
        assert!(receive(&new, &intruder, &offer, &[0x5e; 32]).is_err());
    }
    // A device in the middle that relays with setups of its own gives other digits.
    let genuine = send(&existing, &new, &[0x5e; 32], 10);
    let relayed = send(&intruder, &new, &[0x5e; 32], 11);
    let accept = send(&new, &existing, &[0x5e; 32], 20);
    assert_ne!(digits(&genuine.transcript, &accept.transcript), digits(&relayed.transcript, &accept.transcript));
}

#[test]
fn control_payloads_have_one_encoding() {
    for control in [Control::ReplaceSession { sid: [4; 16] }, Control::LinkOffer, Control::LinkAccept { offer_transcript: [5; 64] }] {
        let encoded = control.encode();
        assert_eq!(Control::decode(&encoded).unwrap(), control);
        let mut longer = encoded.clone();
        longer.push(0);
        assert_eq!(Control::decode(&longer).err(), Some(Error::Input));
    }
    assert_eq!(Control::decode(&[9]).err(), Some(Error::Input));
    assert_eq!(Control::decode(&[]).err(), Some(Error::Input));
}
