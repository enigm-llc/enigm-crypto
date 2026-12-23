//! The Ed25519 rule of section 3.1. The holder of a private key can make signatures that some
//! verifiers accept and others refuse; here they are all refused, wherever the suite uses
//! Ed25519.

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::{clamp_integer, Scalar};
use ecpqai_core::checkpoint::{self, base64_encode, key_id, Checkpoint};
use ecpqai_core::policy::{LogKey, Policy, Witness, WITNESS_ED25519};
use ecpqai_core::{signature, Error};
use enigm_crypto_native::{ed25519_public_key, ed25519_verify, ed25519_verify_cofactorless};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;

/// Signs with R = nonce·B + torsion.
fn sign_with(seed: &[u8; 32], message: &[u8], nonce: u64, torsion: &EdwardsPoint) -> Vec<u8> {
    let expanded = Sha512::digest(seed);
    let secret = Scalar::from_bytes_mod_order(clamp_integer(expanded[..32].try_into().unwrap()));
    let nonce = Scalar::from(nonce);
    let r = (EdwardsPoint::mul_base(&nonce) + torsion).compress().to_bytes();
    let mut hash = Sha512::new();
    hash.update(r);
    hash.update(ed25519_public_key(seed).unwrap());
    hash.update(message);
    let k = Scalar::from_bytes_mod_order_wide(&hash.finalize().into());
    [r, (nonce + k * secret).to_bytes()].concat()
}

/// An ordinary signature, and those that only other rules accept: R with a torsion component,
/// and R of small order, the identity included.
fn signatures(seed: &[u8; 32], message: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut refused: Vec<_> = EIGHT_TORSION[1..].iter().map(|torsion| sign_with(seed, message, 5, torsion)).collect();
    refused.extend(EIGHT_TORSION.iter().map(|torsion| sign_with(seed, message, 0, torsion)));
    (sign_with(seed, message, 5, &EIGHT_TORSION[0]), refused)
}

#[test]
fn the_two_rules_differ_only_where_the_specification_says() {
    let (seed, message) = ([3; 32], b"message");
    let public_key = ed25519_public_key(&seed).unwrap();
    let (ordinary, refused) = signatures(&seed, message);
    assert!(ed25519_verify(&public_key, message, &ordinary) && ed25519_verify_cofactorless(&public_key, message, &ordinary));
    assert_eq!(refused.len(), 15);
    for (index, signature) in refused.iter().enumerate() {
        assert!(ed25519_verify(&public_key, message, signature), "case {index}");
        assert!(!ed25519_verify_cofactorless(&public_key, message, signature), "case {index}");
    }
}

#[test]
fn a_hybrid_signature_follows_the_rule() {
    let seed = [3; 32];
    let key = signature::PrivateKey { ed25519: Zeroizing::new(seed), ml_dsa: Zeroizing::new([4; 32]) };
    let public_key = signature::public_key(&key).unwrap();
    let signed = signature::sign(&key, &public_key, b"purpose", b"message", &[5; 32]).unwrap();
    let with = |half: &[u8]| [half, &signed[signature::ED25519_SIGNATURE..]].concat();
    let (ordinary, refused) = signatures(&seed, &signature::transcript(b"purpose", b"message"));
    assert!(signature::verify(&public_key, b"purpose", b"message", &with(&ordinary)));
    for (index, half) in refused.iter().enumerate() {
        assert!(!signature::verify(&public_key, b"purpose", b"message", &with(half)), "case {index}");
    }
}

#[test]
fn a_witness_cosignature_follows_the_rule() {
    const SECONDS: u64 = NOW / 1000 - 60;
    let (origin, name, seed) = ("keys.example/v1", "a.example/w", [6; 32]);
    let key = signature::PrivateKey { ed25519: Zeroizing::new([8; 32]), ml_dsa: Zeroizing::new([9; 32]) };
    let log_key = signature::public_key(&key).unwrap();
    let witness_key = ed25519_public_key(&seed).unwrap().to_vec();
    let policy = Policy {
        serial: 1,
        issued: NOW - DAY,
        expires: NOW + 60 * DAY,
        write_suites: vec![1],
        read_suites: vec![1],
        min_protocol_version: 1,
        deep_step_days: 0,
        log_keys: vec![LogKey { origin: origin.as_bytes().to_vec(), key: log_key.clone(), not_before: NOW - DAY, not_after: NOW + 60 * DAY }],
        witnesses: vec![Witness { name: name.as_bytes().to_vec(), operator: 1, signature_type: WITNESS_ED25519, key: witness_key.clone() }],
        witness_quorum: 1,
        witness_quorum_pq: 0,
        witness_quorum_both: 0,
    };
    let checkpoint = Checkpoint { origin: origin.to_string(), size: 42, root: [0x5a; 32] };
    let line = |name: &str, id: u32, parts: &[&[u8]]| format!("\u{2014} {name} {}\n", base64_encode(&[&id.to_be_bytes()[..], &parts.concat()].concat()));
    let logged = signature::sign(&key, &log_key, checkpoint::PURPOSE, checkpoint.text().as_bytes(), &[6; 32]).unwrap();
    let logged = line(origin, key_id(origin, checkpoint::LOG_SIGNATURE_TYPE, &log_key), &[&logged]);
    let verify = |cosignature: &[u8]| {
        let cosigned = line(name, key_id(name, &[WITNESS_ED25519], &witness_key), &[&SECONDS.to_be_bytes(), cosignature]);
        checkpoint::verify(format!("{}\n{logged}{cosigned}", checkpoint.text()).as_bytes(), &policy, NOW)
    };
    let (ordinary, refused) = signatures(&seed, &checkpoint::cosigned_text(SECONDS, &checkpoint));
    assert_eq!(verify(&ordinary).as_ref(), Ok(&checkpoint));
    for (index, cosignature) in refused.iter().enumerate() {
        assert_eq!(verify(cosignature), Err(Error::Rejected), "case {index}");
    }
}
