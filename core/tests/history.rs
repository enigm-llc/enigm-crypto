//! History keys on the devices of one account: capsules, rotation, a new device.

use ecpqai_core::history::{Binding, Keyring};
use ecpqai_core::Error;
use zeroize::Zeroizing;

const ACCOUNT: [u8; 16] = [0xaa; 16];

fn binding<'a>(message_id: &'a [u8; 16], content_hash: &'a [u8; 64]) -> Binding<'a> {
    Binding { account_id: &ACCOUNT, conversation_id: &[0xc0; 16], message_id, sender_account_id: &[0xbb; 16], sender_device_id: &[0xb1; 16], content_hash }
}

fn key(byte: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new([byte; 32])
}

#[test]
fn a_capsule_opens_on_every_device_of_the_account() {
    let phone = Keyring::new(&ACCOUNT, 1, key(1));
    let tablet = Keyring::new(&ACCOUNT, 1, key(1));
    let (message_id, content_hash) = ([5; 16], [6; 64]);
    let capsule = phone.wrap(&[7; 32], &binding(&message_id, &content_hash), &[8; 12]).unwrap();
    assert_eq!(tablet.unwrap(&capsule, &binding(&message_id, &content_hash)).unwrap().to_vec(), vec![7; 32]);

    // Next to another message, another object or another account it does not open.
    assert_eq!(tablet.unwrap(&capsule, &binding(&[9; 16], &content_hash)).err(), Some(Error::Rejected));
    assert_eq!(tablet.unwrap(&capsule, &binding(&message_id, &[9; 64])).err(), Some(Error::Rejected));
    let stranger = Keyring::new(&ACCOUNT, 1, key(2));
    assert_eq!(stranger.unwrap(&capsule, &binding(&message_id, &content_hash)).err(), Some(Error::Rejected));
    let mut other_account = binding(&message_id, &content_hash);
    other_account.account_id = &[0xab; 16];
    assert_eq!(tablet.unwrap(&capsule, &other_account).err(), Some(Error::Input));
}

#[test]
fn rotation_moves_every_device_and_keeps_old_history_readable() {
    let mut phone = Keyring::new(&ACCOUNT, 1, key(1));
    let mut tablet = Keyring::new(&ACCOUNT, 1, key(1));
    let (message_id, content_hash) = ([5; 16], [6; 64]);
    let old_capsule = phone.wrap(&[7; 32], &binding(&message_id, &content_hash), &[8; 12]).unwrap();

    let rotation = phone.rotate(key(2), &[1; 12], &[2; 12]).unwrap();
    assert_eq!(rotation.new_epoch, 2);
    // Nothing changes until the service has moved the account.
    assert_eq!(phone.current_epoch(), 1);
    tablet.accept_transfer(&rotation.transfer).unwrap();
    assert_eq!(tablet.current_epoch(), 1);

    phone.confirm(2, &rotation.check).unwrap();
    tablet.confirm(2, &rotation.check).unwrap();
    assert_eq!((phone.current_epoch(), tablet.current_epoch()), (2, 2));

    let new_capsule = tablet.wrap(&[9; 32], &binding(&[10; 16], &content_hash), &[3; 12]).unwrap();
    assert_eq!(&new_capsule[..4], &[0, 0, 0, 2]);
    assert_eq!(phone.unwrap(&new_capsule, &binding(&[10; 16], &content_hash)).unwrap().to_vec(), vec![9; 32]);
    assert_eq!(tablet.unwrap(&old_capsule, &binding(&message_id, &content_hash)).unwrap().to_vec(), vec![7; 32]);
}

#[test]
fn a_rotation_needs_the_previous_key_and_the_services_confirmation() {
    let mut phone = Keyring::new(&ACCOUNT, 1, key(1));
    let rotation = phone.rotate(key(2), &[1; 12], &[2; 12]).unwrap();

    // A device removed before the rotation holds an older key and cannot follow.
    let mut removed = Keyring::new(&ACCOUNT, 1, key(9));
    assert_eq!(removed.accept_transfer(&rotation.transfer).err(), Some(Error::Rejected));

    // The service confirms another key than the one this device holds.
    let mut tablet = Keyring::new(&ACCOUNT, 1, key(1));
    tablet.accept_transfer(&rotation.transfer).unwrap();
    assert_eq!(tablet.confirm(2, &[0; 32]).err(), Some(Error::Rejected));
    assert_eq!(tablet.current_epoch(), 1);
    // A device that has not received the transfer yet waits.
    let mut late = Keyring::new(&ACCOUNT, 1, key(1));
    assert_eq!(late.confirm(2, &rotation.check).err(), Some(Error::Waiting));
    // A transfer for an epoch that is not the next one.
    let mut ahead = Keyring::new(&ACCOUNT, 3, key(1));
    assert_eq!(ahead.accept_transfer(&rotation.transfer).err(), Some(Error::Rejected));
    let mut altered = rotation.transfer.clone();
    altered[20] ^= 1;
    assert_eq!(tablet.accept_transfer(&altered).err(), Some(Error::Rejected));
}

#[test]
fn a_new_device_gets_the_current_key_and_walks_the_links_back() {
    let mut phone = Keyring::new(&ACCOUNT, 1, key(1));
    let (message_id, content_hash) = ([5; 16], [6; 64]);
    let first = phone.wrap(&[7; 32], &binding(&message_id, &content_hash), &[8; 12]).unwrap();
    let mut links = Vec::new();
    for epoch in 2..=3u8 {
        let rotation = phone.rotate(key(epoch), &[epoch; 12], &[epoch + 10; 12]).unwrap();
        phone.confirm(u32::from(epoch), &rotation.check).unwrap();
        links.push(rotation.link);
    }

    let mut laptop = Keyring::from_device_transfer(&ACCOUNT, &phone.device_transfer().unwrap()).unwrap();
    assert_eq!(laptop.current_epoch(), 3);
    assert_eq!(laptop.unwrap(&first, &binding(&message_id, &content_hash)).err(), Some(Error::Waiting));
    // The link of epoch 1 needs the key of epoch 2 first.
    assert_eq!(laptop.open_link(1, &links[0]).err(), Some(Error::Waiting));
    laptop.open_link(2, &links[1]).unwrap();
    laptop.open_link(1, &links[0]).unwrap();
    assert!(laptop.holds(1));
    assert_eq!(laptop.unwrap(&first, &binding(&message_id, &content_hash)).unwrap().to_vec(), vec![7; 32]);
    // A link does not open under another epoch.
    let mut other = Keyring::from_device_transfer(&ACCOUNT, &phone.device_transfer().unwrap()).unwrap();
    assert_eq!(other.open_link(2, &links[0]).err(), Some(Error::Rejected));

    laptop.erase();
    assert!(!laptop.holds(3));
    assert_eq!(laptop.wrap(&[7; 32], &binding(&message_id, &content_hash), &[8; 12]).err(), Some(Error::State));
    assert_eq!(laptop.device_transfer().err(), Some(Error::State));
}
