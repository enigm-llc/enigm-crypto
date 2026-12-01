//! Rough timings of the public-key operations on the machine that runs it.
//! `cargo run --release --example timings`

use std::time::Instant;

use ecpqai_core::{frodo, kem, signature};
use zeroize::Zeroizing;

fn time<T>(name: &str, rounds: u32, mut op: impl FnMut() -> T) {
    let start = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(op());
    }
    println!("{name:<28}{:>10.1} µs", start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds));
}

fn main() {
    let secret = [3u8; 32];
    let peer = kem::x25519_public_key(&[4u8; 32]).unwrap();
    time("X25519 public key", 2000, || kem::x25519_public_key(&secret).unwrap());
    time("X25519 shared secret", 2000, || kem::x25519(&secret, &peer).unwrap());

    let seed = [5u8; 64];
    let public_key = kem::ml_kem_public_key(&seed);
    let (cipher_text, _) = kem::ml_kem_encapsulate(&public_key, &[6; 32]).unwrap();
    time("ML-KEM-1024 key generation", 500, || kem::ml_kem_public_key(&seed));
    time("ML-KEM-1024 encapsulation", 500, || kem::ml_kem_encapsulate(&public_key, &[6; 32]).unwrap());
    time("ML-KEM-1024 decapsulation", 500, || kem::ml_kem_decapsulate(&seed, &public_key, &cipher_text).unwrap());

    let (frodo_public, frodo_private) = frodo::keypair(&[7; frodo::KEYGEN_RANDOMNESS]).unwrap();
    let (frodo_ct, _) = frodo::encapsulate(&frodo_public, &[8; frodo::ENCAPSULATION_RANDOMNESS]).unwrap();
    time("FrodoKEM-1344 key generation", 50, || frodo::keypair(&[7; frodo::KEYGEN_RANDOMNESS]).unwrap());
    time("FrodoKEM-1344 encapsulation", 50, || frodo::encapsulate(&frodo_public, &[8; frodo::ENCAPSULATION_RANDOMNESS]).unwrap());
    time("FrodoKEM-1344 decapsulation", 50, || frodo::decapsulate(&frodo_private, &frodo_ct).unwrap());

    let key = signature::PrivateKey { ed25519: Zeroizing::new([9; 32]), ml_dsa: Zeroizing::new([10; 32]) };
    let identity = signature::public_key(&key).unwrap();
    let signed = signature::sign(&key, &identity, b"setup", b"message", &[11; 32]).unwrap();
    time("Hybrid signature", 200, || signature::sign(&key, &identity, b"setup", b"message", &[11; 32]).unwrap());
    time("Hybrid verification", 200, || signature::verify(&identity, b"setup", b"message", &signed));
}
