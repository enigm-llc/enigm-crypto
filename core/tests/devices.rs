//! Device lists: who may add, remove and update, eras, and the verification code.

use ecpqai_core::devices::{entry_hash, verification_code, Action, DeviceList, Entry};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const ACCOUNT: [u8; 16] = [0xaa; 16];

struct Phone {
    id: [u8; 16],
    key: signature::PrivateKey,
    public_key: Vec<u8>,
}

fn phone(tag: u8) -> Phone {
    let key = signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) };
    let public_key = signature::public_key(&key).unwrap();
    Phone { id: [tag; 16], key, public_key }
}

fn add(device: &Phone) -> Action {
    Action::Add { identity: device.public_key.clone(), suites: vec![1] }
}

/// An entry that continues `list`, signed by `signer`.
fn next(list: &DeviceList, about: [u8; 16], signer: &Phone, action: Action) -> (Vec<u8>, Vec<u8>) {
    let entry = Entry { account_id: ACCOUNT.to_vec(), era: list.era, seq: list.seq + 1, previous: list.head, previous_era_head: [0; 64], device_id: about, signer: signer.id, time: 1000, action };
    (entry.encode().unwrap(), entry.sign(&signer.key, &signer.public_key, &[9; 32]).unwrap())
}

fn genesis(device: &Phone, era: u32, previous_era_head: [u8; 64]) -> (Vec<u8>, Vec<u8>) {
    let entry = Entry { account_id: ACCOUNT.to_vec(), era, seq: 0, previous: [0; 64], previous_era_head, device_id: device.id, signer: device.id, time: 1000, action: add(device) };
    (entry.encode().unwrap(), entry.sign(&device.key, &device.public_key, &[9; 32]).unwrap())
}

fn started(device: &Phone) -> DeviceList {
    let (entry, signed) = genesis(device, 0, [0; 64]);
    DeviceList::start(&entry, &signed, None).unwrap()
}

#[test]
fn an_account_grows_and_shrinks_through_signed_entries() {
    let (first, second, third) = (phone(1), phone(2), phone(3));
    let mut list = started(&first);
    assert_eq!((list.seq, list.active.len()), (0, 1));
    assert_eq!(list.head, list.genesis);

    let (entry, signed) = next(&list, second.id, &first, add(&second));
    assert_eq!(Entry::decode(&entry).unwrap().encode().unwrap(), entry);
    list.apply(&entry, &signed).unwrap();
    assert_eq!(list.head, entry_hash(&entry, &signed));
    // The device that was added can add another one.
    let (entry, signed) = next(&list, third.id, &second, add(&third));
    list.apply(&entry, &signed).unwrap();
    assert_eq!(list.active.len(), 3);

    let (entry, signed) = next(&list, second.id, &second, Action::Update { suites: vec![1, 2] });
    list.apply(&entry, &signed).unwrap();
    assert_eq!(list.member(&second.id).unwrap().suites, vec![1, 2]);

    // Any active device may remove any device.
    let (entry, signed) = next(&list, first.id, &third, Action::Remove);
    list.apply(&entry, &signed).unwrap();
    assert!(list.member(&first.id).is_none());
    assert_eq!((list.seq, list.active.len()), (4, 2));
    assert_eq!(list.member(&third.id).unwrap().added_seq, 2);
    assert_eq!(DeviceList::decode(&list.encode()).unwrap(), list);
}

#[test]
fn entries_from_outside_the_account_are_refused() {
    let (first, second, stranger) = (phone(1), phone(2), phone(7));
    let mut list = started(&first);
    let before = list.clone();

    // Signed by a device that is not in the list, adding itself or another.
    for (about, action) in [(stranger.id, add(&stranger)), (second.id, add(&second))] {
        let (entry, signed) = next(&list, about, &stranger, action);
        assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    }
    // Names an active device as signer but is signed with another key: what the service
    // would have to do to add a device.
    let entry = Entry { account_id: ACCOUNT.to_vec(), era: 0, seq: 1, previous: list.head, previous_era_head: [0; 64], device_id: stranger.id, signer: first.id, time: 1000, action: add(&stranger) };
    let signed = signature::sign(&stranger.key, &stranger.public_key, b"device list entry", &entry.encode().unwrap(), &[9; 32]).unwrap();
    assert_eq!(list.apply(&entry.encode().unwrap(), &signed), Err(Error::Rejected));
    // A valid entry with one bit changed, or with its signature changed.
    let (entry, signed) = next(&list, second.id, &first, add(&second));
    let mut altered = entry.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(list.apply(&altered, &signed).is_err());
    let mut altered = signed.clone();
    altered[100] ^= 1;
    assert_eq!(list.apply(&entry, &altered), Err(Error::Rejected));
    assert_eq!(list, before);
}

#[test]
fn the_chain_cannot_fork_skip_or_repeat() {
    let (first, second, third) = (phone(1), phone(2), phone(3));
    let mut list = started(&first);
    let (add_second, signed_second) = next(&list, second.id, &first, add(&second));
    let (add_third, signed_third) = next(&list, third.id, &first, add(&third));
    list.apply(&add_second, &signed_second).unwrap();
    // Another entry for the same position, and the same entry again.
    assert_eq!(list.apply(&add_third, &signed_third), Err(Error::Rejected));
    assert_eq!(list.apply(&add_second, &signed_second), Err(Error::Rejected));
    // A later position before its turn.
    let mut ahead = list.clone();
    ahead.seq += 1;
    let (entry, signed) = next(&ahead, third.id, &first, add(&third));
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    // An entry of another account or era.
    let mut other = Entry::decode(&next(&list, third.id, &first, add(&third)).0).unwrap();
    other.era = 1;
    let signed = other.sign(&first.key, &first.public_key, &[9; 32]).unwrap();
    assert_eq!(list.apply(&other.encode().unwrap(), &signed), Err(Error::Rejected));
}

#[test]
fn limits_and_rules_of_each_action() {
    let devices: Vec<Phone> = (1..=7).map(phone).collect();
    let mut list = started(&devices[0]);
    for device in &devices[1..5] {
        let (entry, signed) = next(&list, device.id, &devices[0], add(device));
        list.apply(&entry, &signed).unwrap();
    }
    assert_eq!(list.active.len(), 5);
    let (entry, signed) = next(&list, devices[5].id, &devices[0], add(&devices[5]));
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));

    // Only a device updates its own suites.
    let (entry, signed) = next(&list, devices[1].id, &devices[0], Action::Update { suites: vec![1] });
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    // A removed device does not come back, nor does its identity key under another name.
    let (entry, signed) = next(&list, devices[1].id, &devices[0], Action::Remove);
    list.apply(&entry, &signed).unwrap();
    let (entry, signed) = next(&list, devices[1].id, &devices[0], add(&devices[1]));
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    let (entry, signed) = next(&list, devices[6].id, &devices[0], add(&devices[2]));
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    let (entry, signed) = next(&list, devices[1].id, &devices[0], Action::Remove);
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    // A removed device signs nothing.
    let (entry, signed) = next(&list, devices[5].id, &devices[1], add(&devices[5]));
    assert_eq!(list.apply(&entry, &signed), Err(Error::Rejected));
    // Suites have one encoding.
    let unordered = Entry { account_id: ACCOUNT.to_vec(), era: 0, seq: 9, previous: [0; 64], previous_era_head: [0; 64], device_id: [1; 16], signer: [1; 16], time: 0, action: Action::Update { suites: vec![2, 1] } };
    assert_eq!(unordered.encode(), Err(Error::Input));
}

#[test]
fn a_first_entry_must_be_signed_by_the_device_it_adds() {
    let (first, second) = (phone(1), phone(2));
    let entry = Entry { account_id: ACCOUNT.to_vec(), era: 0, seq: 0, previous: [0; 64], previous_era_head: [0; 64], device_id: first.id, signer: second.id, time: 0, action: add(&first) };
    let signed = entry.sign(&second.key, &second.public_key, &[9; 32]).unwrap();
    assert_eq!(DeviceList::start(&entry.encode().unwrap(), &signed, None).err(), Some(Error::Rejected));
    // The key in the entry is the one that must have signed it.
    let entry = Entry { signer: first.id, ..entry };
    let signed = signature::sign(&second.key, &second.public_key, b"device list entry", &entry.encode().unwrap(), &[9; 32]).unwrap();
    assert_eq!(DeviceList::start(&entry.encode().unwrap(), &signed, None).err(), Some(Error::Rejected));
    // Era 1 cannot be presented as the beginning of an account.
    let (entry, signed) = genesis(&first, 1, [0; 64]);
    assert_eq!(DeviceList::start(&entry, &signed, None).err(), Some(Error::Rejected));
}

#[test]
fn a_new_era_follows_the_old_one_unless_it_is_rejected() {
    let (old_phone, new_phone, thief) = (phone(1), phone(2), phone(3));
    let mut old = started(&old_phone);

    let (entry, signed) = genesis(&new_phone, 1, old.head);
    let new = DeviceList::start(&entry, &signed, Some(&old)).unwrap();
    assert_eq!((new.era, new.active.len()), (1, 1));
    assert_ne!(verification_code(&old.genesis, &[5; 64]), verification_code(&new.genesis, &[5; 64]));
    // It must name the head of the old era as the caller holds it.
    let (entry, signed) = genesis(&new_phone, 1, [4; 64]);
    assert_eq!(DeviceList::start(&entry, &signed, Some(&old)).err(), Some(Error::Rejected));
    let (entry, signed) = genesis(&new_phone, 2, old.head);
    assert_eq!(DeviceList::start(&entry, &signed, Some(&old)).err(), Some(Error::Rejected));

    // Someone else starts an era; the old device comes back and rejects it.
    let (stolen, stolen_signed) = genesis(&thief, 1, old.head);
    let stolen_genesis = entry_hash(&stolen, &stolen_signed);
    assert!(DeviceList::start(&stolen, &stolen_signed, Some(&old)).is_ok());
    let (reject, reject_signed) = next(&old, old_phone.id, &old_phone, Action::Reject { genesis: stolen_genesis });
    let head_before = old.head;
    old.apply(&reject, &reject_signed).unwrap();
    assert_ne!(old.head, head_before);
    assert_eq!(DeviceList::start(&stolen, &stolen_signed, Some(&old)).err(), Some(Error::Rejected));
}

#[test]
fn the_verification_code_is_symmetric_and_sixty_digits() {
    let (a, b) = ([1u8; 64], [2u8; 64]);
    let code = verification_code(&a, &b);
    assert_eq!(code.len(), 60);
    assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(code, verification_code(&b, &a));
    assert_ne!(code, verification_code(&a, &[3; 64]));
}

#[test]
fn published_keys_are_accepted_only_from_active_devices() {
    use ecpqai_core::keys::{Owner, ReceivePrivateKey, SetupPrivateKey};
    const DAY: u64 = 24 * 60 * 60 * 1000;
    const NOW: u64 = 1_800_000_000_000;

    let (first, second) = (phone(1), phone(2));
    let mut list = started(&first);
    let owner = |device: &Phone, serial, days| Owner { account_id: ACCOUNT.to_vec(), device_id: device.id, serial, not_before: NOW - DAY, not_after: NOW - DAY + days * DAY };
    let private = ReceivePrivateKey { x25519: Zeroizing::new([4; 32]), ml_kem: Zeroizing::new([5; 64]) };
    let publish = |device: &Phone, serial| {
        let key = private.public(owner(device, serial, 14)).unwrap();
        (key.encode().unwrap(), key.sign(&device.key, &device.public_key, &[9; 32]).unwrap())
    };

    let (key, signed) = publish(&first, 3);
    assert_eq!(list.accept_receive_key(&key, &signed, NOW, 3).unwrap().owner.serial, 3);
    assert_eq!(list.accept_receive_key(&key, &signed, NOW, 4).err(), Some(Error::Rejected));
    assert_eq!(list.accept_receive_key(&key, &signed, NOW + 14 * DAY, 0).err(), Some(Error::Rejected));
    // A receive key is not a setup key.
    assert!(list.accept_setup_key(&key, &signed, NOW, 0).is_err());

    // A device that is not in the list yet, then is, then is removed.
    let (key, signed) = publish(&second, 1);
    assert_eq!(list.accept_receive_key(&key, &signed, NOW, 0).err(), Some(Error::Rejected));
    let (entry, entry_signed) = next(&list, second.id, &first, add(&second));
    list.apply(&entry, &entry_signed).unwrap();
    assert!(list.accept_receive_key(&key, &signed, NOW, 0).is_ok());
    // Signed by another device of the same account in its name.
    let forged = private.public(owner(&second, 2, 14)).unwrap();
    let forged_signed = forged.sign(&first.key, &first.public_key, &[9; 32]).unwrap();
    assert_eq!(list.accept_receive_key(&forged.encode().unwrap(), &forged_signed, NOW, 0).err(), Some(Error::Rejected));
    let (entry, entry_signed) = next(&list, second.id, &first, Action::Remove);
    list.apply(&entry, &entry_signed).unwrap();
    assert_eq!(list.accept_receive_key(&key, &signed, NOW, 0).err(), Some(Error::Rejected));

    let setup_private = SetupPrivateKey { x25519: Zeroizing::new([4; 32]), ml_kem: Zeroizing::new([5; 64]), frodo: Zeroizing::new([6; 112]) };
    let setup_key = setup_private.public(owner(&first, 1, 90)).unwrap();
    let signed = setup_key.sign(&first.key, &first.public_key, &[9; 32]).unwrap();
    assert!(list.accept_setup_key(&setup_key.encode().unwrap(), &signed, NOW, 1).is_ok());
}
