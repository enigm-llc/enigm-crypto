//! Rough timings of the public-key operations on the machine that runs it.
//! `cargo run --release --example timings`

use std::time::Instant;

use ecpqai_core::message::{self, Content, Outline, Recipient};
use ecpqai_core::sending::Sender;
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

    // A message of 1,000 bytes to 504 devices that already have sessions.
    let mut senders: Vec<Sender> = (0..504u32)
        .map(|i| Sender { sid: [i as u8; 16], epoch: 1, n: 0, root: Zeroizing::new([1; 32]), chain_key: Zeroizing::new([i as u8; 32]), setup: None, step: None, epoch_started: 0, threshold: 50, receive_key_id: [0; 32] })
        .collect();
    let outline = Outline { conversation_id: vec![1; 16], message_id: [2; 16], sender_account_id: vec![3; 16], sender_device_id: [4; 16], retention: message::KEPT };
    let content = Content { content_type: 1, sent_at: 0, body: vec![5; 1000] };
    let device = [6u8; 16];
    time("Message to 504 devices", 20, || {
        let object = message::seal(&outline, &content, &[7; 32], &[8; 12]).unwrap();
        let mut recipients: Vec<_> = senders.iter_mut().map(|sender| Recipient { sender, device_id: &device, state: None, nonce: [9; 12] }).collect();
        message::packets(&object, message::KEPT, &[7; 32], &mut recipients).unwrap()
    });

    // The write a message to 504 devices causes: 504 session records of 200 bytes, one batch.
    let path = std::env::temp_dir().join(format!("ecpqai-timings-{}.db", std::process::id()));
    let mut counter = 0u64;
    let random: ecpqai_core::store::Random = Box::new(move |out: &mut [u8]| {
        counter += 1;
        out[..8].copy_from_slice(&counter.to_be_bytes());
    });
    let mut store = ecpqai_core::store::Store::open(&path, &[1; 32], 0, random).unwrap();
    time("Store batch of 504 records", 20, || {
        let mut batch = ecpqai_core::store::Batch::new();
        for index in 0..504u32 {
            batch.put(1, &index.to_be_bytes(), &[index as u8; 200]);
        }
        store.commit(batch).unwrap()
    });
    time("Store read of 504 records", 20, || (0..504u32).map(|index| store.get(1, &index.to_be_bytes()).unwrap().unwrap().len()).sum::<usize>());
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
