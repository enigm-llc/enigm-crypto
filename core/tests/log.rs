//! The log operator's side: what it builds must be what clients and witnesses accept.

use ecpqai_core::checkpoint::{self, base64_decode, Checkpoint, Note};
use ecpqai_core::log;
use ecpqai_core::policy::{LogKey, Policy, Witness, WITNESS_ED25519, WITNESS_ML_DSA_44};
use ecpqai_core::transparency::{self as kt, AccountProof, AccountState, Hash};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;
const ORIGIN: &str = "keys.example/v2";

fn leaves(count: usize) -> Vec<Hash> {
    (0..count).map(|i| kt::leaf_hash(&(i as u32).to_be_bytes())).collect()
}

#[test]
fn proofs_built_by_the_operator_are_accepted_by_the_verifier() {
    let all = leaves(40);
    for size in 1..=40usize {
        let root = log::tree_root(&all[..size]).unwrap();
        for index in 0..size {
            let proof = log::inclusion_proof(index, &all[..size]).unwrap();
            kt::verify_inclusion(index as u64, size as u64, &all[index], &proof, &root).unwrap();
        }
        for old in 1..=size {
            let proof = log::consistency_proof(old, &all[..size]).unwrap();
            kt::verify_consistency(old as u64, size as u64, &log::tree_root(&all[..old]).unwrap(), &root, &proof).unwrap();
        }
    }
    assert_eq!(log::tree_root(&[]).err(), Some(Error::Input));
    assert_eq!(log::inclusion_proof(3, &all[..3]).err(), Some(Error::Input));
    assert_eq!(log::consistency_proof(0, &all[..3]).err(), Some(Error::Input));
    assert_eq!(log::consistency_proof(4, &all[..3]).err(), Some(Error::Input));
}

#[test]
fn the_account_map_gives_a_proof_for_every_account() {
    for count in [1u8, 2, 3, 8, 50] {
        let mut entries: Vec<(Hash, Hash)> = (0..count).map(|i| (kt::account_tag(&[i; 16]), [i; 32])).collect();
        entries.sort();
        let root = log::map_root(&entries).unwrap();
        for (key, value) in &entries {
            let proof = log::map_proof(&entries, key).unwrap();
            assert_eq!(&proof.value, value);
            kt::verify_map(&root, key, &proof).unwrap();
        }
        assert_eq!(log::map_proof(&entries, &[0xee; 32]).err(), Some(Error::Input));
        // Entries out of order, or a key twice, are refused rather than built into a tree
        // in which a key could have two places.
        if count > 1 {
            let mut unordered = entries.clone();
            unordered.swap(0, 1);
            assert_eq!(log::map_root(&unordered).err(), Some(Error::Input));
            let mut repeated = entries.clone();
            repeated[1].0 = repeated[0].0;
            assert_eq!(log::map_root(&repeated).err(), Some(Error::Input));
        }
    }
    assert_eq!(log::map_root(&[]).unwrap(), kt::map_empty());
}

#[test]
fn a_checkpoint_signed_by_the_operator_is_accepted_by_clients_and_readable_by_witnesses() {
    let key = signature::PrivateKey { ed25519: Zeroizing::new([8; 32]), ml_dsa: Zeroizing::new([9; 32]) };
    let public_key = signature::public_key(&key).unwrap();
    let witness_seed = [3u8; 32];
    let witness_key = enigm_crypto_native::ed25519_public_key(&witness_seed).unwrap();

    // An account's entry goes into the log.
    let account = [0x42u8; 16];
    let (entry_hash, genesis_hash) = ([5u8; 64], [6u8; 64]);
    let tag = kt::account_tag(&account);
    let map = vec![(tag, kt::value(0, 3, &entry_hash, &genesis_hash))];
    let map_root = log::map_root(&map).unwrap();
    let event = kt::event(&tag, 0, 3, &entry_hash);
    let mut tree = leaves(6);
    tree.push(kt::leaf_hash(&kt::leaf(&event, &map_root)));
    let checkpoint = Checkpoint { origin: ORIGIN.to_string(), size: tree.len() as u64, root: log::tree_root(&tree).unwrap() };

    let note = log::sign_checkpoint(&key, &public_key, &checkpoint, &[1; 32]).unwrap();
    // Witnesses read the Ed25519 note signature with the log's verifier key.
    let vkey = log::log_vkey(ORIGIN, &public_key).unwrap();
    let parts: Vec<&str> = vkey.splitn(3, '+').collect();
    assert_eq!(parts[0], ORIGIN);
    let material = base64_decode(parts[2]).unwrap();
    assert_eq!((material[0], material.len()), (1, 33));
    let parsed = Note::parse(note.as_bytes()).unwrap();
    assert_eq!(parsed.signatures.len(), 2);
    let (_, id, value) = &parsed.signatures[0];
    assert_eq!(format!("{id:08x}"), parts[1]);
    assert!(enigm_crypto_native::ed25519_verify(&material[1..], parsed.text.as_bytes(), value));

    // A witness cosigns; the operator takes its answer and appends it.
    let seconds = NOW / 1000 - 10;
    let mut bytes = checkpoint::key_id("w.example", &[WITNESS_ED25519], &witness_key).to_be_bytes().to_vec();
    bytes.extend_from_slice(&seconds.to_be_bytes());
    bytes.extend_from_slice(&enigm_crypto_native::ed25519_sign(&witness_seed, &checkpoint::cosigned_text(seconds, &checkpoint)).unwrap());
    let answer = format!("\u{2014} w.example {}\n", checkpoint::base64_encode(&bytes));
    let taken = log::witness_answer(&checkpoint, "w.example", &[(WITNESS_ED25519, witness_key.to_vec())], &answer).unwrap();
    assert_eq!((taken.accepted.len(), taken.ignored), (1, 0));
    let published = format!("{note}{}\n", taken.accepted[0].1);

    // A client with the policy accepts the checkpoint and the proof for the account.
    let policy = Policy {
        serial: 1,
        issued: NOW - DAY,
        expires: NOW + DAY,
        write_suites: vec![1],
        read_suites: vec![1],
        min_protocol_version: 1,
        deep_step_days: 0,
        log_keys: vec![LogKey { origin: ORIGIN.as_bytes().to_vec(), key: public_key.clone(), not_before: NOW - DAY, not_after: NOW + DAY }],
        witnesses: vec![Witness { name: b"w.example".to_vec(), operator: 1, signature_type: WITNESS_ED25519, key: witness_key.to_vec() }],
        witness_quorum: 1,
        witness_quorum_pq: 0,
        witness_quorum_both: 0,
    };
    let accepted = checkpoint::verify(published.as_bytes(), &policy, NOW).unwrap();
    assert_eq!(accepted, checkpoint);
    let proof = AccountProof { last_event: event, map_root, inclusion: log::inclusion_proof(tree.len() - 1, &tree).unwrap(), map: log::map_proof(&map, &tag).unwrap() };
    let state = AccountState { account_id: &account, era: 0, seq: 3, entry_hash: &entry_hash, genesis_hash: &genesis_hash };
    kt::verify_account(accepted.size, &accepted.root, &state, &proof).unwrap();
    // Without the witness line the same note is not enough.
    assert_eq!(checkpoint::verify(note.as_bytes(), &policy, NOW), Err(Error::Rejected));
}

#[test]
fn the_answer_of_a_real_witness_is_taken_whole_or_reported() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let note = std::fs::read_to_string(format!("{directory}/dual-cosigned-checkpoint.txt")).unwrap();
    let listed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{directory}/dual-witness.json")).unwrap()).unwrap();
    let keys: Vec<(u8, Vec<u8>)> = listed.as_array().unwrap().iter().map(|witness| (witness["type"].as_u64().unwrap() as u8, base64_decode(witness["publicKey"].as_str().unwrap()).unwrap())).collect();
    let name = listed[0]["name"].as_str().unwrap();
    let checkpoint = Note::parse(note.as_bytes()).unwrap().checkpoint;
    // What the witness returned: its two lines.
    let answer: String = note.lines().filter(|line| line.contains(name)).map(|line| format!("{line}\n")).collect();
    assert_eq!(answer.lines().count(), 2);

    let taken = log::witness_answer(&checkpoint, name, &keys, &answer).unwrap();
    assert_eq!(taken.accepted.iter().map(|(signature_type, _)| *signature_type).collect::<Vec<_>>(), vec![WITNESS_ED25519, WITNESS_ML_DSA_44]);
    assert_eq!(taken.ignored, 0);

    // An operator that only lists the classical key is told that a line was left out.
    let classical: Vec<(u8, Vec<u8>)> = keys.iter().filter(|(signature_type, _)| *signature_type == WITNESS_ED25519).cloned().collect();
    let taken = log::witness_answer(&checkpoint, name, &classical, &answer).unwrap();
    assert_eq!((taken.accepted.len(), taken.ignored), (1, 1));

    // A line of a listed key that does not verify makes the whole answer an error.
    let other = Checkpoint { size: checkpoint.size + 1, ..checkpoint.clone() };
    assert_eq!(log::witness_answer(&other, name, &keys, &answer).err(), Some(Error::Rejected));
}
