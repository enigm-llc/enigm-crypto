//! FrodoKEM-1344-AES against the authors' known-answer file.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes256;
use ecpqai_core::{frodo, Error};
use sha2::{Digest, Sha256};

/// The AES-256 counter generator that the known-answer files draw their random bytes from.
struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    fn new(seed: &[u8; 48]) -> Self {
        let mut drbg = Drbg { key: [0; 32], v: [0; 16] };
        drbg.update(Some(seed));
        drbg
    }

    fn block(&mut self) -> [u8; 16] {
        for byte in self.v.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        let mut block = aes::Block::from(self.v);
        Aes256::new_from_slice(&self.key).unwrap().encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, data: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        if let Some(data) = data {
            temp.iter_mut().zip(data).for_each(|(t, d)| *t ^= d);
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(16) {
            let block = self.block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
        out
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn field<'a>(entry: &'a str, name: &str) -> &'a str {
    entry.lines().find_map(|line| line.strip_prefix(&format!("{name} = "))).expect("field")
}

#[test]
fn known_answers() {
    let file = include_str!("kat/frodokem-1344-aes.rsp");
    let entries: Vec<&str> = file.split("\n\n").filter(|entry| entry.starts_with("count")).collect();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        let mut drbg = Drbg::new(&hex(field(entry, "seed")).try_into().unwrap());
        let (public_key, private_key) = frodo::keypair(&drbg.bytes()).unwrap();
        assert_eq!(public_key, hex(field(entry, "pk")));
        assert_eq!(private_key.to_vec(), hex(field(entry, "sk")));
        let (cipher_text, secret) = frodo::encapsulate(&public_key, &drbg.bytes()).unwrap();
        assert_eq!(cipher_text, hex(field(entry, "ct")));
        assert_eq!(secret.to_vec(), hex(field(entry, "ss")));
        assert_eq!(frodo::decapsulate(&private_key, &cipher_text).unwrap().to_vec(), secret.to_vec());
    }
}

/// All hundred entries of the authors' file. The file is 17 MB, so what is kept here is the
/// SHA-256 of its seed, pk, sk, ct and ss fields in order; the seeds come, as in the file,
/// from the generator started with the bytes 0 to 47.
#[test]
fn all_known_answers() {
    let mut seeds = Drbg::new(&core::array::from_fn(|i| i as u8));
    let mut digest = Sha256::new();
    for _ in 0..100 {
        let seed: [u8; 48] = seeds.bytes();
        let mut drbg = Drbg::new(&seed);
        let (public_key, private_key) = frodo::keypair(&drbg.bytes()).unwrap();
        let (cipher_text, secret) = frodo::encapsulate(&public_key, &drbg.bytes()).unwrap();
        assert_eq!(frodo::decapsulate(&private_key, &cipher_text).unwrap().to_vec(), secret.to_vec());
        digest.update(seed);
        digest.update(&public_key);
        digest.update(&private_key);
        digest.update(&cipher_text);
        digest.update(&secret);
    }
    assert_eq!(digest.finalize().as_slice(), hex("4eeb1ca0f5f78f2f66c77be5678b281daa5276a5bf43a1bac2a1fbb1c03570e2"));
}

#[test]
fn a_changed_ciphertext_gives_another_secret() {
    let (public_key, private_key) = frodo::keypair(&[7; frodo::KEYGEN_RANDOMNESS]).unwrap();
    let (mut cipher_text, secret) = frodo::encapsulate(&public_key, &[9; frodo::ENCAPSULATION_RANDOMNESS]).unwrap();
    cipher_text[100] ^= 1;
    assert_ne!(frodo::decapsulate(&private_key, &cipher_text).unwrap().to_vec(), secret.to_vec());
}

#[test]
fn sizes_are_checked() {
    assert_eq!(frodo::encapsulate(&[0; 10], &[0; frodo::ENCAPSULATION_RANDOMNESS]).unwrap_err(), Error::Input);
    assert_eq!(frodo::decapsulate(&[0; 10], &[0; frodo::CIPHERTEXT]).unwrap_err(), Error::Input);
    assert_eq!(frodo::decapsulate(&[0; frodo::PRIVATE_KEY], &[0; 10]).unwrap_err(), Error::Input);
}

/// The selection between the real secret and the rejection value must not depend on which
/// one is chosen. This checks the result; the generated code is checked on the release
/// binaries.
#[test]
fn rejection_is_deterministic_and_differs_per_ciphertext() {
    let (public_key, private_key) = frodo::keypair(&[1; frodo::KEYGEN_RANDOMNESS]).unwrap();
    let (cipher_text, secret) = frodo::encapsulate(&public_key, &[2; frodo::ENCAPSULATION_RANDOMNESS]).unwrap();
    let mut first = cipher_text.clone();
    first[100] ^= 1;
    let mut second = cipher_text.clone();
    second[frodo::CIPHERTEXT - 1] ^= 1;
    let rejected_first = frodo::decapsulate(&private_key, &first).unwrap();
    let rejected_second = frodo::decapsulate(&private_key, &second).unwrap();
    assert_eq!(rejected_first.to_vec(), frodo::decapsulate(&private_key, &first).unwrap().to_vec());
    assert_ne!(rejected_first.to_vec(), secret.to_vec());
    assert_ne!(rejected_first.to_vec(), rejected_second.to_vec());
    assert_eq!(frodo::decapsulate(&private_key, &cipher_text).unwrap().to_vec(), secret.to_vec());
}
