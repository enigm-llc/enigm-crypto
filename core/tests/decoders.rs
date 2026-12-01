//! Decoders against damaged input: truncated, extended, mutated and random bytes.
//!
//! No decoder may panic, and whatever a decoder accepts must encode back to the same
//! bytes, so that a structure has one encoding.

use ecpqai_core::checkpoint::{base64_decode, base64_encode, Note};
use ecpqai_core::devices::{Action, DeviceList, Entry};
use ecpqai_core::history::Keyring;
use ecpqai_core::keys::{Owner, ReceiveKey, SetupKey};
use ecpqai_core::linking::{Control, LinkCode};
use ecpqai_core::message;
use ecpqai_core::packet::{Packet, Sections, State, Step};
use ecpqai_core::policy::{LogKey, Policy, Signed, Witness};
use ecpqai_core::receiving::{Receiver, StoredKey};
use ecpqai_core::sending::Sender;
use ecpqai_core::setup::{Claims, Header};
use ecpqai_core::{root, signature};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() >> 16) as usize % bound
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| (self.next() >> 24) as u8).collect()
    }

    /// Random bytes of a random length below `bound`.
    fn some(&mut self, bound: usize) -> Vec<u8> {
        let length = self.below(bound);
        self.bytes(length)
    }
}

/// Runs a decoder over variations of a valid encoding. The decoder returns the encoding of
/// what it accepted, or `None`.
fn hammer(name: &str, valid: &[u8], decode: &dyn Fn(&[u8]) -> Option<Vec<u8>>) {
    hammer_with(name, valid, decode, true);
}

/// `self_delimiting` is false for a format that is a list of lines, where a shorter input
/// can be a valid encoding of fewer lines. What is accepted must still be canonical.
fn hammer_with(name: &str, valid: &[u8], decode: &dyn Fn(&[u8]) -> Option<Vec<u8>>, self_delimiting: bool) {
    assert_eq!(decode(valid).as_deref(), Some(valid), "{name}: the valid encoding");
    let mut random = Random(0x1234_5678_9abc_def1 ^ valid.len() as u64);
    // Every prefix up to a bound, and prefixes spread over the rest.
    let step = (valid.len() / 400).max(1);
    for length in (0..valid.len()).step_by(step).chain(valid.len().saturating_sub(70)..valid.len()) {
        match decode(&valid[..length]) {
            Some(encoded) if !self_delimiting => assert_eq!(encoded, &valid[..length], "{name}: truncated to {length}"),
            other => assert_eq!(other, None, "{name}: truncated to {length}"),
        }
    }
    for extra in [1usize, 2, 17] {
        let mut longer = valid.to_vec();
        longer.extend(random.bytes(extra));
        match decode(&longer) {
            Some(encoded) if !self_delimiting => assert_eq!(encoded, longer, "{name}: {extra} trailing bytes"),
            other => assert_eq!(other, None, "{name}: {extra} trailing bytes"),
        }
    }
    for _ in 0..3000 {
        let mut mutated = valid.to_vec();
        for _ in 0..1 + random.below(3) {
            let position = if random.below(4) == 0 { random.below(valid.len()) } else { random.below(valid.len().min(160)) };
            mutated[position] ^= 1 << random.below(8);
        }
        if let Some(encoded) = decode(&mutated) {
            assert_eq!(encoded, mutated, "{name}: accepted bytes must be canonical");
        }
    }
    for _ in 0..2000 {
        let garbage = random.some(valid.len().min(300) + 40);
        if let Some(encoded) = decode(&garbage) {
            assert_eq!(encoded, garbage, "{name}: accepted random bytes must be canonical");
        }
    }
}

fn owner(days: u64) -> Owner {
    Owner { account_id: vec![1; 20], device_id: [2; 16], serial: 3, not_before: NOW, not_after: NOW + days * DAY }
}

#[test]
fn published_keys() {
    let receive = ReceiveKey { owner: owner(14), x25519: [4; 32], ml_kem: vec![5; 1568] };
    hammer("receive key", &receive.encode().unwrap(), &|data| ReceiveKey::decode(data).ok().map(|key| key.encode().unwrap()));
    let setup = SetupKey { owner: owner(90), x25519: [4; 32], ml_kem: vec![5; 1568], frodo: vec![6; 21520] };
    hammer("setup key", &setup.encode().unwrap(), &|data| SetupKey::decode(data).ok().map(|key| key.encode().unwrap()));
}

#[test]
fn setups_and_packets() {
    let header = Header { setup_key_id: [1; 32], receive_key_id: [2; 32], ephemeral: [3; 32], ml_kem_ct: vec![4; 1568], frodo_ct: vec![5; 21696], created: NOW, flags: 1, nonce: [6; 12] };
    let header = header.encode().unwrap();
    hammer("setup header", &header, &|data| Header::decode(data).ok().map(|header| header.encode().unwrap()));
    let claims = Claims { sender_account_id: vec![1; 24], sender_device_id: [2; 16], sender_era: 1, sender_seq: 2, sender_head: [3; 32], recipient_era: 4, recipient_seq: 5, recipient_head: [6; 32] };
    hammer("claims", &claims.encode().unwrap(), &|data| Claims::decode(data).ok().map(|claims| claims.encode().unwrap()));

    let state = State { sender_era: 1, sender_seq: 2, sender_head: [3; 16], recipient_era: 4, recipient_seq: 5, recipient_head: [6; 16], sender_receive_key: [7; 8] };
    let step = Step { receive_key_id: [1; 32], ephemeral: [2; 32], ml_kem_ct: vec![3; 1568], deep: Some(([4; 32], vec![5; 21696])) }.encode().unwrap();
    let body = [0x77u8; 50];
    let packet = |sections: Sections| [sections.encode().unwrap(), vec![9; 12], body.to_vec()].concat();
    let cases = [
        ("plain packet", packet(Sections { sid: &[1; 16], epoch: 3, n: 4, setup: None, step: None, state: None, detached: false })),
        ("packet with step and state", packet(Sections { sid: &[1; 16], epoch: 3, n: 0, setup: None, step: Some((7, &step)), state: Some(&state), detached: true })),
        ("packet with setup", packet(Sections { sid: &[1; 16], epoch: 0, n: 1, setup: Some((&header, &[8; 4800])), step: None, state: Some(&state), detached: false })),
    ];
    for (name, valid) in &cases {
        // A packet has no canonical re-encoding of its own: rebuild it from its sections.
        let rebuild = |data: &[u8]| {
            let parsed = Packet::decode(data).ok()?;
            let mut sid = [0u8; 16];
            sid[..8].copy_from_slice(&parsed.sid);
            let step = parsed.step.as_ref().map(|(pn, _)| (*pn, parsed.step_bytes));
            let sections = Sections { sid: &sid, epoch: parsed.epoch, n: parsed.n, setup: parsed.setup, step, state: parsed.state.as_ref(), detached: parsed.detached };
            Some([sections.encode().ok()?, parsed.nonce.to_vec(), parsed.body.to_vec()].concat())
        };
        assert_eq!(rebuild(valid).as_deref(), Some(&valid[..]), "{name}");
        let mut random = Random(valid.len() as u64 + 99);
        for length in 0..valid.len().min(120) {
            if let Some(rebuilt) = rebuild(&valid[..length]) {
                assert_eq!(rebuilt, &valid[..length], "{name}: truncated to {length}");
            }
        }
        for _ in 0..3000 {
            let mut mutated = valid.clone();
            let position = random.below(valid.len().min(64));
            mutated[position] ^= 1 << random.below(8);
            if let Some(rebuilt) = rebuild(&mutated) {
                assert_eq!(rebuilt, mutated, "{name}: mutated at {position}");
            }
        }
        for _ in 0..2000 {
            let garbage = random.some(200);
            if let Some(rebuilt) = rebuild(&garbage) {
                assert_eq!(rebuilt, garbage, "{name}: random bytes");
            }
        }
    }
}

#[test]
fn device_list_entries_and_records() {
    let entry = |action: Action| Entry { account_id: vec![1; 16], era: 2, seq: 3, previous: [4; 64], previous_era_head: [0; 64], device_id: [5; 16], signer: [6; 16], time: NOW, action };
    for (name, action) in [
        ("add entry", Action::Add { identity: vec![7; signature::PUBLIC_KEY], suites: vec![1, 2] }),
        ("update entry", Action::Update { suites: vec![1] }),
        ("remove entry", Action::Remove),
        ("reject entry", Action::Reject { genesis: [8; 64] }),
    ] {
        hammer(name, &entry(action).encode().unwrap(), &|data| Entry::decode(data).ok().map(|entry| entry.encode().unwrap()));
    }

    let key = signature::PrivateKey { ed25519: Zeroizing::new([1; 32]), ml_dsa: Zeroizing::new([2; 32]) };
    let public_key = signature::public_key(&key).unwrap();
    let first = Entry { account_id: vec![1; 16], era: 0, seq: 0, previous: [0; 64], previous_era_head: [0; 64], device_id: [5; 16], signer: [5; 16], time: NOW, action: Action::Add { identity: public_key.clone(), suites: vec![1] } };
    let list = DeviceList::start(&first.encode().unwrap(), &first.sign(&key, &public_key, &[9; 32]).unwrap(), None).unwrap();
    hammer("device list record", &list.encode(), &|data| DeviceList::decode(data).ok().map(|list| list.encode()));
}

#[test]
fn policies_and_notes() {
    let policy = Policy {
        serial: 1,
        issued: NOW,
        expires: NOW + 30 * DAY,
        write_suites: vec![1],
        read_suites: vec![1, 2],
        min_protocol_version: 1,
        deep_step_days: 30,
        log_keys: vec![LogKey { origin: b"keys.example/v1".to_vec(), key: vec![7; signature::PUBLIC_KEY], not_before: NOW, not_after: NOW + 30 * DAY }],
        witnesses: vec![Witness { name: b"a".to_vec(), operator: 1, signature_type: 6, key: vec![1; 1312] }, Witness { name: b"b".to_vec(), operator: 2, signature_type: 4, key: vec![2; 32] }],
        witness_quorum: 2,
        witness_quorum_pq: 1,
    };
    let encoded = policy.encode().unwrap();
    hammer("policy", &encoded, &|data| Policy::decode(data).ok().map(|policy| policy.encode().unwrap()));
    let signed = Signed { policy: encoded, signatures: vec![(0, vec![3; root::SIGNATURE]), (2, vec![4; root::SIGNATURE])] }.encode().unwrap();
    hammer("signed policy", &signed, &|data| Signed::decode(data).ok().map(|signed| signed.encode().unwrap()));

    let note = format!("keys.example/v1\n42\n{}\n\n\u{2014} keys.example/v1 {}\n\u{2014} w.example {}\n", base64_encode(&[5; 32]), base64_encode(&[6; 68]), base64_encode(&[7; 76]));
    let rebuild = |data: &[u8]| {
        let parsed = Note::parse(data).ok()?;
        let mut out = format!("{}\n", parsed.checkpoint.text());
        for (name, id, bytes) in &parsed.signatures {
            out.push_str(&format!("\u{2014} {name} {}\n", base64_encode(&[&id.to_be_bytes()[..], bytes].concat())));
        }
        Some(out.into_bytes())
    };
    hammer_with("checkpoint note", note.as_bytes(), &rebuild, false);

    let mut random = Random(77);
    for _ in 0..5000 {
        let data = random.some(40);
        assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
        let text: String = random.some(24).iter().map(|byte| char::from(b"ABab01+/=-_ \n"[usize::from(*byte) % 13])).collect();
        if let Ok(decoded) = base64_decode(&text) {
            assert_eq!(base64_encode(&decoded), text);
        }
    }
}

#[test]
fn linking_and_stored_records() {
    let code = LinkCode { account_id: vec![1; 16], device_id: [2; 16], identity_key_id: [3; 32], secret: Zeroizing::new([4; 32]), expires: NOW + 60_000 };
    hammer("link code", &code.encode().unwrap(), &|data| LinkCode::decode(data, NOW).ok().map(|code| code.encode().unwrap().to_vec()));
    for control in [Control::ReplaceSession { sid: [1; 16] }, Control::LinkOffer, Control::LinkAccept { offer_transcript: [2; 64] }] {
        let encoded = control.encode();
        if encoded.len() > 1 {
            hammer("control", &encoded, &|data| Control::decode(data).ok().map(|control| control.encode()));
        }
    }

    let sender = Sender { sid: [1; 16], epoch: 2, n: 3, root: Zeroizing::new([4; 32]), chain_key: Zeroizing::new([5; 32]), setup: None, step: Some((6, vec![7; 1633])), epoch_started: NOW, threshold: 50, receive_key_id: [8; 32] };
    hammer("sender record", &sender.encode(), &|data| Sender::decode(data).ok().map(|sender| sender.encode().to_vec()));
    let receiver = Receiver { sid: [1; 16], epoch: 2, next: 3, root: Zeroizing::new([4; 32]), chain_key: Zeroizing::new([5; 32]), stored: vec![StoredKey { epoch: 1, n: 9, key: Zeroizing::new([6; 32]), stored_at: NOW }] };
    hammer("receiver record", &receiver.encode(), &|data| Receiver::decode(data).ok().map(|receiver| receiver.encode().to_vec()));
    let mut keyring = Keyring::new(&[1; 16], 1, Zeroizing::new([2; 32]));
    keyring.rotate(Zeroizing::new([3; 32]), &[4; 12], &[5; 12]).unwrap();
    hammer("keyring record", &keyring.encode(), &|data| Keyring::decode(&[1; 16], data).ok().map(|keyring| keyring.encode().to_vec()));
}

#[test]
fn message_objects() {
    let outline = message::Outline { conversation_id: vec![1; 16], message_id: [2; 16], sender_account_id: vec![3; 16], sender_device_id: [4; 16], retention: 0 };
    let content = message::Content { content_type: 1, sent_at: NOW, body: b"some text".to_vec() };
    let object = message::seal(&outline, &content, &[5; 32], &[6; 12]).unwrap();
    let key = message::ContentKey { retention: 0, key: Zeroizing::new([5; 32]), content_hash: object.content_hash, state: None };
    assert!(message::open(&object.bytes, &outline, &key).is_ok());
    let mut random = Random(4242);
    for length in 0..object.bytes.len() {
        assert!(message::open(&object.bytes[..length], &outline, &key).is_err());
        let _ = message::content_hash_of(&object.bytes[..length]);
    }
    for _ in 0..5000 {
        let mut mutated = object.bytes.clone();
        let position = random.below(mutated.len());
        mutated[position] ^= 1 << random.below(8);
        assert!(message::open(&mutated, &outline, &key).is_err(), "bit flipped at {position}");
        let _ = message::content_hash_of(&mutated);
        let garbage = random.some(200);
        assert!(message::open(&garbage, &outline, &key).is_err());
        let _ = message::content_hash_of(&garbage);
    }
}
