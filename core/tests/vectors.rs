//! The core must reproduce the vectors written by the Python reference in `reference/`.

use ecpqai_core::{content, files, history, padding, session, Error};
use serde_json::Value;

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex string");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn arr<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().expect("length")
}

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../reference/vectors/ec-pqai-v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors file")).expect("vectors json")
}

#[test]
fn padding_matches() {
    for case in vectors()["padding"].as_array().unwrap() {
        let data = hex(&case["data"]);
        let padded = hex(&case["padded"]);
        assert_eq!(padding::pad(&data), padded);
        assert_eq!(padding::unpad(&padded).unwrap(), &data[..]);
    }
}

#[test]
fn padding_rejects_bad_input() {
    let mut padded = padding::pad(b"hello");
    *padded.last_mut().unwrap() = 1;
    assert_eq!(padding::unpad(&padded), Err(Error::Input));
    let mut longer = padding::pad(b"hello");
    longer.extend_from_slice(&[0u8; 64]);
    assert_eq!(padding::unpad(&longer), Err(Error::Input));
    assert_eq!(padding::unpad(&[0u8; 10]), Err(Error::Input));
}

#[test]
fn content_matches() {
    let all = vectors();
    let v = &all["content"];
    let encoded = hex(&v["header"]);
    // Header layout: version, suite, conversation, message, sender account, sender device, retention, nonce.
    let conversation = &encoded[7..23];
    let message_id: [u8; 16] = encoded[23..39].try_into().unwrap();
    let sender_account = &encoded[43..59];
    let sender_device: [u8; 16] = encoded[59..75].try_into().unwrap();
    let nonce: [u8; 12] = encoded[76..88].try_into().unwrap();
    let header = content::MessageHeader {
        conversation_id: conversation,
        message_id: &message_id,
        sender_account_id: sender_account,
        sender_device_id: &sender_device,
        retention: encoded[75],
        nonce: &nonce,
    };
    assert_eq!(header.encode(), encoded);

    let key = hex(&v["content_key"]);
    let body = hex(&v["content"]);
    let (commitment, ciphertext) = content::encrypt(&key, &header, &body).unwrap();
    assert_eq!(commitment.to_vec(), hex(&v["commitment"]));
    assert_eq!(ciphertext, hex(&v["ciphertext"]));
    assert_eq!(content::content_hash(&header, &commitment, &ciphertext).to_vec(), hex(&v["content_hash"]));
    assert_eq!(content::decrypt(&key, &header, &commitment, &ciphertext).unwrap(), body);

    let mut other_key = key.clone();
    other_key[0] ^= 1;
    assert_eq!(content::decrypt(&other_key, &header, &commitment, &ciphertext), Err(Error::Rejected));
    let mut altered = ciphertext.clone();
    altered[0] ^= 1;
    assert_eq!(content::decrypt(&key, &header, &commitment, &altered), Err(Error::Rejected));
}

#[test]
fn session_matches() {
    let all = vectors();
    let v = &all["session"];
    let th = session::setup_transcript(
        &hex(&v["setup_header"]), &hex(&v["recipient_account_id"]),
        &hex(&v["recipient_device_id"]), &hex(&v["recipient_identity_key_id"]),
    );
    assert_eq!(th.to_vec(), hex(&v["th"]));

    let (ss_x, ss_m, ss_f, claims) = (hex(&v["ss_x"]), hex(&v["ss_m"]), hex(&v["ss_f"]), hex(&v["claims"]));
    let keys = session::setup_keys(&th, &ss_x, &ss_m, &ss_f, &claims, b"");
    assert_eq!(keys.seal_key.to_vec(), hex(&v["seal_key"]));
    assert_eq!(keys.sid.to_vec(), hex(&v["sid"]));
    assert_eq!(keys.root.to_vec(), hex(&v["root"]));
    let with_psk = session::setup_keys(&th, &ss_x, &ss_m, &ss_f, &claims, &hex(&v["psk"]));
    assert_eq!(with_psk.root.to_vec(), hex(&v["root_with_psk"]));

    let (r0, ck0) = session::epoch(&keys.root, b"", &keys.sid, 0, &th);
    assert_eq!(r0.to_vec(), hex(&v["epoch0_root"]));
    assert_eq!(ck0.to_vec(), hex(&v["epoch0_chain_key"]));

    let mut chain = ck0.clone();
    for expected in v["epoch0_message_keys"].as_array().unwrap() {
        assert_eq!(session::message_key(&chain).to_vec(), hex(expected));
        chain = session::next_chain_key(&chain);
    }

    let t1 = session::step_transcript(&keys.sid, 1, &hex(&v["step"]));
    assert_eq!(t1.to_vec(), hex(&v["step_transcript"]));
    let secret = session::step_secret(&hex(&v["step_ss_x"]), &hex(&v["step_ss_m"]), None);
    let (r1, ck1) = session::epoch(&r0, &secret, &keys.sid, 1, &t1);
    assert_eq!(r1.to_vec(), hex(&v["epoch1_root"]));
    assert_eq!(ck1.to_vec(), hex(&v["epoch1_chain_key"]));

    let device: [u8; 16] = arr(&v["recipient_device_id"]);
    assert_eq!(
        session::packet_aad(&hex(&v["packet_header"]), &session::detached_binding(&device)),
        hex(&v["packet_aad_detached"])
    );
}

#[test]
fn history_matches() {
    let all = vectors();
    let v = &all["history"];
    let (account, conversation, sender) = (hex(&v["account_id"]), hex(&v["conversation_id"]), hex(&v["sender_account_id"]));
    let binding = history::Binding {
        account_id: &account,
        conversation_id: &conversation,
        message_id: &arr(&v["message_id"]),
        sender_account_id: &sender,
        sender_device_id: &arr(&v["sender_device_id"]),
        content_hash: &arr(&v["content_hash"]),
    };
    let (hk1, hk2, key): ([u8; 32], [u8; 32], [u8; 32]) = (arr(&v["history_key_1"]), arr(&v["history_key_2"]), arr(&v["content_key"]));

    let capsule: [u8; 64] = arr(&v["capsule"]);
    let nonce: [u8; 12] = capsule[4..16].try_into().unwrap();
    assert_eq!(history::wrap(&hk1, 1, &nonce, &key, &binding).unwrap(), capsule);
    assert_eq!(history::unwrap(&hk1, &capsule, &binding).unwrap().to_vec(), key);
    assert_eq!(history::unwrap(&hk2, &capsule, &binding).unwrap_err(), Error::Rejected);
    let other = history::Binding { account_id: b"someone else", ..binding };
    assert_eq!(history::unwrap(&hk1, &capsule, &other).unwrap_err(), Error::Rejected);

    assert_eq!(history::check(&account, &hk2).to_vec(), hex(&v["check_2"]));

    let record = hex(&v["link_1"]);
    assert_eq!(history::link(&account, 1, &hk2, &hk1, &record[..12].try_into().unwrap()).unwrap(), record);
    assert_eq!(history::open_link(&account, 1, &hk2, &record).unwrap().to_vec(), hk1);

    let transfer = hex(&v["rotation_transfer"]);
    assert_eq!(history::rotation_transfer(&account, 2, &hk1, &hk2, &transfer[5..17].try_into().unwrap()).unwrap(), transfer);
    let (epoch, opened) = history::open_rotation_transfer(&account, &hk1, &transfer).unwrap();
    assert_eq!((epoch, opened.to_vec()), (2, hk2.to_vec()));
}

#[test]
fn file_matches() {
    let all = vectors();
    let v = &all["file"];
    let header: [u8; files::HEADER] = arr(&v["header"]);
    assert_eq!(files::header(&header[3..19].try_into().unwrap(), &header[19..51].try_into().unwrap()), header);

    let key: [u8; 32] = arr(&v["file_key"]);
    let data: Vec<u8> = (0..v["data_length"].as_u64().unwrap()).map(|i| (i % 256) as u8).collect();
    let encrypted = files::encrypt(&key, &header, &data).unwrap();
    assert_eq!(encrypted.commitment.to_vec(), hex(&v["commitment"]));
    assert_eq!(encrypted.chunk_list, hex(&v["chunk_list"]));
    assert_eq!(encrypted.file_hash.to_vec(), hex(&v["file_hash"]));
    let lengths: Vec<u64> = v["chunk_lengths"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap()).collect();
    assert_eq!(encrypted.chunks.iter().map(|chunk| chunk.len() as u64).collect::<Vec<_>>(), lengths);

    let decrypted = files::decrypt(&key, &header, &encrypted.commitment, &encrypted.chunks, &encrypted.chunk_list, &encrypted.file_hash);
    assert_eq!(decrypted.unwrap(), data);

    let mut swapped = encrypted.chunks.clone();
    swapped.swap(0, 1);
    assert_eq!(
        files::decrypt(&key, &header, &encrypted.commitment, &swapped, &encrypted.chunk_list, &encrypted.file_hash),
        Err(Error::Rejected)
    );
    let other = files::encrypt(&key, &header, b"another file").unwrap();
    assert_eq!(
        files::decrypt(&key, &header, &encrypted.commitment, &other.chunks, &other.chunk_list, &encrypted.file_hash),
        Err(Error::Rejected)
    );
}

fn counting(start: u8, length: usize) -> Vec<u8> {
    (0..length).map(|i| start.wrapping_add(i as u8)).collect()
}

#[test]
fn structures_match() {
    use ecpqai_core::encoding::hash;
    use ecpqai_core::keys::{Owner, ReceiveKey, SetupKey};
    use ecpqai_core::setup::{Claims, Header};
    use ecpqai_core::signature;

    let all = vectors();
    let v = &all["structures"];
    let day = 24 * 60 * 60 * 1000;
    let not_before = v["not_before"].as_u64().unwrap();
    let owner = |days: u64| Owner {
        account_id: hex(&v["account_id"]),
        device_id: arr(&v["device_id"]),
        serial: v["serial"].as_u64().unwrap() as u32,
        not_before,
        not_after: not_before + days * day,
    };
    let receive_key = ReceiveKey { owner: owner(14), x25519: arr(&v["x25519"]), ml_kem: counting(2, 1568) };
    let setup_key = SetupKey { owner: owner(90), x25519: arr(&v["x25519"]), ml_kem: counting(2, 1568), frodo: counting(3, 21520) };
    assert_eq!(hash(&receive_key.encode().unwrap()).to_vec(), hex(&v["receive_key_hash"]));
    assert_eq!(receive_key.id().unwrap().to_vec(), hex(&v["receive_key_id"]));
    assert_eq!(hash(&setup_key.encode().unwrap()).to_vec(), hex(&v["setup_key_hash"]));
    assert_eq!(setup_key.id().unwrap().to_vec(), hex(&v["setup_key_id"]));

    let header = Header {
        setup_key_id: setup_key.id().unwrap(),
        receive_key_id: receive_key.id().unwrap(),
        ephemeral: arr(&v["ephemeral"]),
        ml_kem_ct: counting(5, 1568),
        frodo_ct: counting(6, 21696),
        created: v["created"].as_u64().unwrap(),
        flags: v["flags"].as_u64().unwrap() as u8,
        nonce: arr(&v["nonce"]),
    };
    let encoded_header = header.encode().unwrap();
    assert_eq!(hash(&encoded_header).to_vec(), hex(&v["setup_header_hash"]));
    assert_eq!(Header::decode(&encoded_header).unwrap(), header);

    let claims = Claims {
        sender_account_id: hex(&v["sender_account_id"]),
        sender_device_id: arr(&v["sender_device_id"]),
        sender_era: 1,
        sender_seq: 4,
        sender_head: arr(&v["sender_head"]),
        recipient_era: 2,
        recipient_seq: 9,
        recipient_head: arr(&v["recipient_head"]),
    };
    let encoded_claims = claims.encode().unwrap();
    assert_eq!(encoded_claims, hex(&v["claims"]));
    assert_eq!(Claims::decode(&encoded_claims).unwrap(), claims);

    let mut identity = hex(&v["identity_ed25519"]);
    identity.extend_from_slice(&counting(0x0b, 2592));
    let identity_key_id = signature::identity_key_id(&identity).unwrap();
    assert_eq!(identity_key_id.to_vec(), hex(&v["identity_key_id"]));
    let th = session::setup_transcript(&encoded_header, &hex(&v["account_id"]), &hex(&v["device_id"]), &identity_key_id);
    assert_eq!(th.to_vec(), hex(&v["th"]));
    let signed = ecpqai_core::encoding::frame(&[&th, &encoded_claims]);
    assert_eq!(signature::transcript(b"setup", &signed), hex(&v["signed_message"]));
}

#[test]
fn packets_match() {
    use ecpqai_core::encoding::hash;
    use ecpqai_core::packet::{self, Packet, State, Step};
    use ecpqai_core::sending::{Outgoing, Sender};
    use zeroize::Zeroizing;

    let all = vectors();
    let v = &all["packet"];
    let content_hash: [u8; 64] = arr(&v["content_hash"]);
    let device: [u8; 16] = arr(&v["recipient_device_id"]);
    let mut sender = Sender {
        sid: arr(&v["sid"]),
        epoch: 4,
        n: 2,
        root: Zeroizing::new(arr(&v["root"])),
        chain_key: Zeroizing::new(arr(&v["chain_key"])),
        setup: None,
        step: None,
        epoch_started: 0,
        threshold: 50,
        receive_key_id: [0; 32],
    };
    let mut data = vec![0u8];
    data.extend_from_slice(&counting(0x72, 32));
    let first = sender
        .packet(&Outgoing { content_hash: Some(&content_hash), recipient_device_id: &device, state: None, payload_type: packet::PAYLOAD_CONTENT_KEY, data: &data, nonce: counting(0x62, 12).try_into().unwrap() })
        .unwrap();
    assert_eq!(first, hex(&v["content_key_packet"]));
    assert_eq!(first.len(), 79);

    let state = State { sender_era: 1, sender_seq: 4, sender_head: counting(0x82, 16).try_into().unwrap(), recipient_era: 2, recipient_seq: 9, recipient_head: counting(0x92, 16).try_into().unwrap(), sender_receive_key: counting(0xa2, 8).try_into().unwrap() };
    assert_eq!(state.encode(), hex(&v["state"]));
    let second = sender
        .packet(&Outgoing { content_hash: None, recipient_device_id: &device, state: Some(&state), payload_type: packet::PAYLOAD_NONE, data: &[], nonce: counting(0x63, 12).try_into().unwrap() })
        .unwrap();
    assert_eq!(second, hex(&v["detached_packet"]));
    let parsed = Packet::decode(&second).unwrap();
    assert_eq!((parsed.epoch, parsed.n, parsed.detached, parsed.state), (4, 3, true, Some(state)));

    // The step of the vector, applied by hand: the sender's own step draws fresh keys.
    let step = Step { receive_key_id: counting(0xb2, 32).try_into().unwrap(), ephemeral: counting(0xc2, 32).try_into().unwrap(), ml_kem_ct: counting(0xd2, 1568), deep: None }.encode().unwrap();
    assert_eq!(hash(&step).to_vec(), hex(&v["step_hash"]));
    let transcript = session::step_transcript(&sender.sid, 5, &step);
    let secret = session::step_secret(&hex(&v["step_ss_x"]), &hex(&v["step_ss_m"]), None);
    let (root, chain_key) = session::epoch(&sender.root, &secret, &sender.sid, 5, &transcript);
    assert_eq!(root.to_vec(), hex(&v["root_5"]));
    assert_eq!(chain_key.to_vec(), hex(&v["chain_key_5"]));
    sender.step = Some((sender.n, step));
    sender.epoch = 5;
    sender.n = 0;
    sender.root = root;
    sender.chain_key = chain_key;
    let third = sender
        .packet(&Outgoing { content_hash: Some(&content_hash), recipient_device_id: &device, state: None, payload_type: packet::PAYLOAD_CONTROL, data: b"step", nonce: counting(0x64, 12).try_into().unwrap() })
        .unwrap();
    assert_eq!(third.len() as u64, v["step_packet_length"].as_u64().unwrap());
    assert_eq!(hash(&third).to_vec(), hex(&v["step_packet_hash"]));
}

#[test]
fn device_list_entries_match() {
    use ecpqai_core::devices::{entry_hash, verification_code, Action, Entry};
    use ecpqai_core::encoding::hash;

    let all = vectors();
    let v = &all["device_list"];
    let account = hex(&v["account_id"]);
    let (first, second): ([u8; 16], [u8; 16]) = (arr(&v["first_device"]), arr(&v["second_device"]));
    let mut identity = counting(0x0a, 32);
    identity.extend_from_slice(&counting(0x0b, 2592));
    let entry = |seq: u32, previous: [u8; 64], device_id: [u8; 16], time: u64, action: Action| Entry { account_id: account.clone(), era: 0, seq, previous, previous_era_head: [0; 64], device_id, signer: first, time, action };

    let add = entry(0, [0; 64], first, 1_800_000_000_000, Action::Add { identity, suites: vec![1] }).encode().unwrap();
    assert_eq!(hash(&add).to_vec(), hex(&v["add_hash"]));
    let head = entry_hash(&add, &counting(0x0c, 4691));
    assert_eq!(head.to_vec(), hex(&v["add_entry_hash"]));

    let update = entry(1, head, first, 1_800_000_000_001, Action::Update { suites: vec![1, 2] });
    assert_eq!(update.encode().unwrap(), hex(&v["update"]));
    assert_eq!(Entry::decode(&hex(&v["update"])).unwrap(), update);
    let remove = entry(2, counting(0x0d, 64).try_into().unwrap(), second, 1_800_000_000_002, Action::Remove);
    assert_eq!(remove.encode().unwrap(), hex(&v["remove"]));

    assert_eq!(verification_code(&head, &arr(&v["verification_other"])), v["verification_code"].as_str().unwrap());
}

#[test]
fn membership_entries_match() {
    use ecpqai_core::membership::{entry_hash, Change, Entry, Role};

    let all = vectors();
    let v = &all["membership"];
    let (founder, member, other) = (hex(&v["founder"]), hex(&v["member"]), hex(&v["other"]));
    let entry = |seq: u32, previous: [u8; 64], signer_seq: u32, signer_head: [u8; 16], time: u64, changes: Vec<Change>| Entry {
        suite: ecpqai_core::SUITE,
        conversation_id: hex(&v["conversation_id"]),
        seq,
        previous,
        signer_account_id: founder.clone(),
        signer_device_id: arr(&v["signer_device_id"]),
        signer_era: 0,
        signer_seq,
        signer_head,
        time,
        changes,
    };

    let first = entry(0, [0; 64], 3, arr(&v["signer_head"]), 1_800_000_000_000, vec![
        Change::Add { account_id: founder.clone(), role: Role::Administrator },
        Change::Add { account_id: member.clone(), role: Role::Member },
        Change::Add { account_id: other.clone(), role: Role::Administrator },
    ]);
    assert_eq!(first.encode().unwrap(), hex(&v["first"]));
    assert_eq!(Entry::decode(&hex(&v["first"])).unwrap(), first);
    let head = entry_hash(&hex(&v["first"]), &counting(0x0e, 4691));
    assert_eq!(head.to_vec(), hex(&v["first_entry_hash"]));

    let second = entry(1, head, 4, arr(&v["signer_head_2"]), 1_800_000_000_005, vec![
        Change::Remove { account_id: member },
        Change::Role { account_id: other, role: Role::Member },
    ]);
    assert_eq!(second.encode().unwrap(), hex(&v["second"]));
    assert_eq!(Entry::decode(&hex(&v["second"])).unwrap(), second);
}
