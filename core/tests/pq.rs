//! Key establishment and signatures against vectors from an independent implementation.
//! Regenerate with `node core/tests/pq-vectors.mjs`.

use ecpqai_core::{kem, signature, Error};
use serde_json::Value;
use zeroize::Zeroizing;

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex string");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn arr<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().expect("length")
}

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pq-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors file")).expect("vectors json")
}

#[test]
fn ml_kem_1024_matches() {
    for case in vectors()["kem"].as_array().unwrap() {
        let seed: [u8; 64] = arr(&case["seed"]);
        let public_key = hex(&case["publicKey"]);
        assert_eq!(public_key.len(), kem::ML_KEM_PUBLIC_KEY);
        assert_eq!(kem::ml_kem_public_key(&seed), public_key);
        let (cipher_text, shared) = kem::ml_kem_encapsulate(&public_key, &arr(&case["randomness"])).unwrap();
        assert_eq!(cipher_text, hex(&case["cipherText"]));
        assert_eq!(shared.to_vec(), hex(&case["sharedSecret"]));
        assert_eq!(kem::ml_kem_decapsulate(&seed, &public_key, &cipher_text).unwrap().to_vec(), shared.to_vec());

        let mut other_key = public_key.clone();
        other_key[0] ^= 1;
        assert_eq!(kem::ml_kem_decapsulate(&seed, &other_key, &cipher_text).unwrap_err(), Error::KeyMismatch);
        assert_eq!(kem::ml_kem_decapsulate(&seed, &public_key, &cipher_text[1..]).unwrap_err(), Error::Input);
        // A modified ciphertext decapsulates to an unrelated secret (implicit rejection).
        let mut altered = cipher_text.clone();
        altered[0] ^= 1;
        assert_ne!(kem::ml_kem_decapsulate(&seed, &public_key, &altered).unwrap().to_vec(), shared.to_vec());
    }
}

#[test]
fn ml_kem_rejects_a_key_outside_the_field() {
    assert_eq!(kem::ml_kem_encapsulate(&[0xff; kem::ML_KEM_PUBLIC_KEY], &[0; 32]).unwrap_err(), Error::Input);
}

#[test]
fn x25519_matches() {
    for case in vectors()["dh"].as_array().unwrap() {
        let secret: [u8; 32] = arr(&case["scalar"]);
        assert_eq!(kem::x25519_public_key(&secret).unwrap().to_vec(), hex(&case["publicKey"]));
        assert_eq!(kem::x25519(&secret, &arr(&case["peer"])).unwrap().to_vec(), hex(&case["shared"]));
    }
    assert_eq!(kem::x25519(&[1; 32], &[0; 32]).unwrap_err(), Error::Rejected);
}

#[test]
fn hybrid_signature_matches() {
    for case in vectors()["signatures"].as_array().unwrap() {
        let key = signature::PrivateKey {
            ed25519: Zeroizing::new(arr(&case["ed25519Seed"])),
            ml_dsa: Zeroizing::new(arr(&case["mlDsaSeed"])),
        };
        let public_key = hex(&case["publicKey"]);
        let purpose = case["purpose"].as_str().unwrap().as_bytes();
        let message = hex(&case["message"]);
        assert_eq!(signature::public_key(&key).unwrap(), public_key);
        assert_eq!(signature::identity_key_id(&public_key).unwrap().to_vec(), hex(&case["identityKeyId"]));
        assert_eq!(signature::transcript(purpose, &message), hex(&case["transcript"]));

        let signed = signature::sign(&key, &public_key, purpose, &message, &arr(&case["randomness"])).unwrap();
        assert_eq!(signed.len(), signature::SIGNATURE);
        assert_eq!(signed, hex(&case["signature"]));
        assert!(signature::verify(&public_key, purpose, &message, &signed));

        // Each half alone must fail: alter one signature at a time.
        let mut ed_broken = signed.clone();
        ed_broken[0] ^= 1;
        assert!(!signature::verify(&public_key, purpose, &message, &ed_broken));
        let mut ml_broken = signed.clone();
        *ml_broken.last_mut().unwrap() ^= 1;
        assert!(!signature::verify(&public_key, purpose, &message, &ml_broken));

        assert!(!signature::verify(&public_key, b"another purpose", &message, &signed));
        assert!(!signature::verify(&public_key, purpose, b"another message", &signed));
        let mut other_key = public_key.clone();
        other_key[40] ^= 1;
        assert_eq!(signature::sign(&key, &other_key, purpose, &message, &[0; 32]).unwrap_err(), Error::KeyMismatch);
    }
}
