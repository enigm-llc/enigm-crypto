//! Root signatures and the policy: three of five roots, serials, expiry, the operator quorum.

use ecpqai_core::policy::{self, LogKey, Policy, Signed, Witness, WITNESS_ED25519, WITNESS_ML_DSA_44};
use ecpqai_core::{root, signature, Error};
use std::sync::OnceLock;
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;

struct Root {
    key: root::PrivateKey,
    public_key: Vec<u8>,
}

/// The five root keys. SLH-DSA key generation is slow, so they are made once.
fn roots() -> &'static Vec<Root> {
    static ROOTS: OnceLock<Vec<Root>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        (1..=5u8)
            .map(|tag| {
                let key = root::PrivateKey { hybrid: signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) }, slh_dsa: Zeroizing::new([tag ^ 0x33; 96]) };
                let public_key = root::public_key(&key).unwrap();
                Root { key, public_key }
            })
            .collect()
    })
}

fn public_keys() -> Vec<Vec<u8>> {
    roots().iter().map(|root| root.public_key.clone()).collect()
}

fn witness(name: &str, operator: u8, signature_type: u8) -> Witness {
    Witness { name: name.as_bytes().to_vec(), operator, signature_type, key: name.as_bytes().to_vec() }
}

/// Four operators; the first runs three witnesses.
fn sample(serial: u32) -> Policy {
    Policy {
        serial,
        issued: NOW - DAY,
        expires: NOW + 60 * DAY,
        write_suites: vec![1],
        read_suites: vec![1],
        min_protocol_version: 1,
        deep_step_days: 0,
        log_keys: vec![LogKey { origin: b"keys.example/v1".to_vec(), key: vec![7; signature::PUBLIC_KEY], not_before: NOW - DAY, not_after: NOW + 60 * DAY }],
        witnesses: vec![
            witness("a-1", 1, WITNESS_ML_DSA_44),
            witness("a-2", 1, WITNESS_ML_DSA_44),
            witness("a-3", 1, WITNESS_ED25519),
            witness("b", 2, WITNESS_ML_DSA_44),
            witness("c", 3, WITNESS_ED25519),
            witness("d", 4, WITNESS_ED25519),
        ],
        witness_quorum: 3,
        witness_quorum_pq: 1,
        witness_quorum_both: 0,
    }
}

fn signed_by(policy: &Policy, signers: &[usize]) -> Vec<u8> {
    let encoded = policy.encode().unwrap();
    let signatures = signers.iter().map(|index| (*index as u8, root::sign(&roots()[*index].key, &roots()[*index].public_key, policy::PURPOSE, &encoded, &[9; 32]).unwrap())).collect();
    Signed { policy: encoded, signatures }.encode().unwrap()
}

#[test]
fn a_root_signature_needs_all_three_algorithms() {
    let root = &roots()[0];
    assert_eq!(root.public_key.len(), root::PUBLIC_KEY);
    let signed = root::sign(&root.key, &root.public_key, b"policy", b"message", &[9; 32]).unwrap();
    assert_eq!(signed.len(), 34483);
    assert!(root::verify(&root.public_key, b"policy", b"message", &signed));
    assert!(!root::verify(&root.public_key, b"policy", b"other", &signed));
    assert!(!root::verify(&root.public_key, b"checkpoint", b"message", &signed));
    assert!(!root::verify(&roots()[1].public_key, b"policy", b"message", &signed));
    // One bit in each of the three signatures.
    for offset in [10, 64 + 100, 64 + 4627 + 1000, signed.len() - 1] {
        let mut altered = signed.clone();
        altered[offset] ^= 1;
        assert!(!root::verify(&root.public_key, b"policy", b"message", &altered), "offset {offset}");
    }
    assert_eq!(root::sign(&root.key, &roots()[1].public_key, b"policy", b"message", &[9; 32]).err(), Some(Error::KeyMismatch));
}

#[test]
fn three_of_the_five_roots_must_sign() {
    let policy = sample(5);
    assert_eq!(Policy::decode(&policy.encode().unwrap()).unwrap(), policy);
    let keys = public_keys();
    assert_eq!(policy::accept(&signed_by(&policy, &[0, 2, 4]), &keys, 5, NOW).unwrap(), policy);
    assert_eq!(policy::accept(&signed_by(&policy, &[0, 1, 2, 3, 4]), &keys, 5, NOW).unwrap(), policy);
    // Two roots, as an attacker holding two stolen keys has, are not enough.
    assert_eq!(policy::accept(&signed_by(&policy, &[1, 3]), &keys, 5, NOW).err(), Some(Error::Rejected));
    // The same root twice is one root.
    assert_eq!(policy::accept(&signed_by(&policy, &[1, 1, 3]), &keys, 5, NOW).err(), Some(Error::Rejected));
    // A signature that does not verify is not counted.
    let mut signed = Signed::decode(&signed_by(&policy, &[0, 2, 4])).unwrap();
    signed.signatures[1].1[70] ^= 1;
    assert_eq!(policy::accept(&signed.encode().unwrap(), &keys, 5, NOW).err(), Some(Error::Rejected));
    // Signatures do not carry over to another policy.
    let mut signed = Signed::decode(&signed_by(&policy, &[0, 2, 4])).unwrap();
    signed.policy = sample(6).encode().unwrap();
    assert_eq!(policy::accept(&signed.encode().unwrap(), &keys, 5, NOW).err(), Some(Error::Rejected));
    // A client holds exactly five root keys, and a policy carries at most five signatures.
    let valid = signed_by(&policy, &[0, 2, 4]);
    let mut invalid = keys.clone();
    invalid[3] = invalid[1].clone();
    assert_eq!(policy::accept(&valid, &invalid, 5, NOW).err(), Some(Error::Input));
    invalid[3].clear();
    assert_eq!(policy::accept(&valid, &invalid, 5, NOW).err(), Some(Error::Input));
    assert_eq!(policy::accept(&signed_by(&policy, &[0, 2, 4]), &keys[..4], 5, NOW).err(), Some(Error::Input));
    let mut six = Signed::decode(&signed_by(&policy, &[0, 1, 2, 3, 4])).unwrap();
    six.signatures.push(six.signatures[0].clone());
    assert_eq!(six.encode().err(), Some(Error::Input));
}

#[test]
fn an_older_or_expired_policy_is_not_applied() {
    let keys = public_keys();
    let signed = signed_by(&sample(5), &[0, 1, 2]);
    assert_eq!(policy::accept(&signed, &keys, 6, NOW).err(), Some(Error::Rejected));
    assert_eq!(policy::accept(&signed, &keys, 5, NOW + 61 * DAY).err(), Some(Error::Rejected));
    assert_eq!(policy::accept(&signed, &keys, 5, NOW - 2 * DAY).err(), Some(Error::Rejected));

    let policy = sample(5);
    assert!(policy.allows_new_sessions(NOW + 89 * DAY));
    assert!(!policy.allows_new_sessions(NOW + 91 * DAY));
    let mut too_long = sample(5);
    too_long.expires = too_long.issued + 91 * DAY;
    assert_eq!(too_long.encode().err(), Some(Error::Input));
}

#[test]
fn a_policy_only_narrows_what_the_client_writes() {
    let mut policy = sample(5);
    policy.write_suites = vec![1, 2, 9];
    policy.read_suites = vec![1, 2, 9];
    // The client implements 1 and 2; suite 9 is unknown to it and suite 3 is not listed.
    assert_eq!(policy.write_suites_for(&[1, 2, 3]), vec![1, 2]);
    assert_eq!(policy.write_suites_for(&[3]), Vec::<u16>::new());
    assert!(policy.may_read(2) && !policy.may_read(3));
    // What may be written must be readable.
    policy.read_suites = vec![1, 2];
    assert_eq!(policy.encode().err(), Some(Error::Input));
}

#[test]
fn the_quorum_counts_operators() {
    let policy = sample(5);
    // The three witnesses of one operator are one operator.
    assert!(!policy.quorum_met(&[0, 1, 2]));
    assert!(!policy.quorum_met(&[0, 1, 2, 3]));
    assert!(policy.quorum_met(&[0, 3, 4]));
    assert!(policy.quorum_met(&[2, 3, 5]));
    // Three operators, none with a post-quantum cosignature.
    assert!(!policy.quorum_met(&[2, 4, 5]));
    assert!(!policy.quorum_met(&[3, 4]));
    // Positions outside the list and repeated positions add nothing.
    assert!(!policy.quorum_met(&[3, 3, 4, 4, 17]));

    // A witness of an unknown type satisfies nothing.
    let mut unknown = sample(5);
    unknown.witnesses[5].signature_type = 0x77;
    assert!(!unknown.quorum_met(&[3, 4, 5]));
    assert!(unknown.quorum_met(&[0, 3, 4]));
}

#[test]
fn a_policy_cannot_ask_for_more_than_its_witnesses_can_give() {
    let mut policy = sample(5);
    policy.witness_quorum = 5;
    assert_eq!(policy.encode().err(), Some(Error::Input));
    let mut policy = sample(5);
    policy.witness_quorum_pq = 3;
    assert_eq!(policy.encode().err(), Some(Error::Input));
    let mut policy = sample(5);
    policy.witness_quorum_pq = 4;
    policy.witness_quorum = 3;
    assert_eq!(policy.encode().err(), Some(Error::Input));
    let mut policy = sample(5);
    policy.witness_quorum = 0;
    assert_eq!(policy.encode().err(), Some(Error::Input));
    // The same key listed twice.
    let mut policy = sample(5);
    policy.witnesses[1].key = policy.witnesses[0].key.clone();
    assert_eq!(policy.encode().err(), Some(Error::Input));

    let encoded = sample(5).encode().unwrap();
    let mut longer = encoded.clone();
    longer.push(0);
    assert_eq!(Policy::decode(&longer).err(), Some(Error::Input));
    assert_eq!(Policy::decode(&encoded[..encoded.len() - 1]).err(), Some(Error::Input));
}

/// The verification the clients rely on, against the vectors NIST publishes for FIPS 205.
#[test]
fn slh_dsa_matches_the_official_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kat/slh-dsa-sha2-256s-sigver.json");
    let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let hex = |value: &serde_json::Value| -> Vec<u8> {
        let text = value.as_str().unwrap();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    };
    let tests = vectors["tests"].as_array().unwrap();
    assert!(tests.iter().filter(|test| test["testPassed"].as_bool().unwrap()).count() >= 2);
    for test in tests {
        let verified = root::slh_dsa_verify(&hex(&test["pk"]), &hex(&test["message"]), &hex(&test["context"]), &hex(&test["signature"]));
        assert_eq!(verified, test["testPassed"].as_bool().unwrap(), "case {}: {}", test["tcId"], test["reason"]);
    }
}

#[test]
fn both_cosignatures_can_be_required_from_every_operator() {
    // Three operators, each with a classical and a post-quantum witness.
    let mut policy = sample(5);
    policy.witnesses = vec![
        witness("a-ed", 1, WITNESS_ED25519),
        witness("a-pq", 1, WITNESS_ML_DSA_44),
        witness("b-ed", 2, WITNESS_ED25519),
        witness("b-pq", 2, WITNESS_ML_DSA_44),
        witness("c-ed", 3, WITNESS_ED25519),
        witness("c-pq", 3, WITNESS_ML_DSA_44),
    ];
    policy.witness_quorum = 2;
    policy.witness_quorum_pq = 2;
    policy.witness_quorum_both = 2;
    assert_eq!(Policy::decode(&policy.encode().unwrap()).unwrap(), policy);

    // Both cosignatures from two operators.
    assert!(policy.quorum_met(&[0, 1, 2, 3]));
    assert!(policy.quorum_met(&[2, 3, 4, 5]));
    // Only the classical ones, from all three: no fallback.
    assert!(!policy.quorum_met(&[0, 2, 4]));
    // Only the post-quantum ones, from all three.
    assert!(!policy.quorum_met(&[1, 3, 5]));
    // Classical from two operators and post-quantum from two others: one operator has both.
    assert!(!policy.quorum_met(&[0, 2, 3, 5]));
    // Both from one operator and one of each from the others.
    assert!(!policy.quorum_met(&[0, 1, 2, 5]));

    // A policy cannot require both from more operators than can give both.
    let mut impossible = sample(5);
    impossible.witness_quorum_both = 1;
    assert!(impossible.encode().is_ok());
    impossible.witness_quorum_both = 2;
    assert_eq!(impossible.encode().err(), Some(Error::Input));
}
