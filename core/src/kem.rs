//! Key establishment components of suite EC-PQAI-1 (section 3.2): X25519 and ML-KEM-1024.
//!
//! Private keys are seeds. Operations that use a private key also take the public key stored
//! with it and fail if the seed does not derive it.

use ml_kem::array::Array;
use ml_kem::{ml_kem_1024, Decapsulate, KeyExport};
use zeroize::{Zeroize, Zeroizing};

use crate::primitives::equal;
use crate::{Error, Result};

pub const X25519_KEY: usize = 32;
pub const ML_KEM_SEED: usize = 64;
pub const ML_KEM_PUBLIC_KEY: usize = 1568;
pub const ML_KEM_CIPHERTEXT: usize = 1568;
pub const SHARED_SECRET: usize = 32;

fn native<T>(result: core::result::Result<T, enigm_crypto_native::Error>) -> Result<T> {
    result.map_err(|error| match error {
        enigm_crypto_native::Error::Input => Error::Input,
        enigm_crypto_native::Error::KeyMismatch => Error::KeyMismatch,
        enigm_crypto_native::Error::Rejected => Error::Rejected,
    })
}

pub fn x25519_public_key(secret: &[u8; X25519_KEY]) -> Result<[u8; X25519_KEY]> {
    native(enigm_crypto_native::x25519_public_key(secret))
}

/// RFC 7748. Low-order public keys and an all-zero result are rejected.
pub fn x25519(secret: &[u8; X25519_KEY], public_key: &[u8; X25519_KEY]) -> Result<Zeroizing<[u8; SHARED_SECRET]>> {
    native(enigm_crypto_native::x25519(secret, public_key))
}

fn decapsulation_key(seed: &[u8; ML_KEM_SEED]) -> ml_kem_1024::DecapsulationKey {
    let mut seed = Zeroizing::new(ml_kem::Seed::from(*seed));
    let key = ml_kem_1024::DecapsulationKey::from_seed(*seed);
    seed.zeroize();
    key
}

pub fn ml_kem_public_key(seed: &[u8; ML_KEM_SEED]) -> Vec<u8> {
    decapsulation_key(seed).encapsulation_key().to_bytes().to_vec()
}

/// FIPS 203 encapsulation with the 32 random bytes supplied by the caller. Public keys that
/// fail the modulus check are rejected.
pub fn ml_kem_encapsulate(public_key: &[u8], randomness: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET]>)> {
    let encoded: [u8; ML_KEM_PUBLIC_KEY] = public_key.try_into().map_err(|_| Error::Input)?;
    let key = ml_kem_1024::EncapsulationKey::new(&Array::from(encoded)).map_err(|_| Error::Input)?;
    let mut m = Zeroizing::new(Array::from(*randomness));
    let (cipher_text, mut shared) = key.encapsulate_deterministic(&m);
    m.zeroize();
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET]);
    secret.copy_from_slice(&shared);
    shared.zeroize();
    Ok((cipher_text.to_vec(), secret))
}

pub fn ml_kem_decapsulate(seed: &[u8; ML_KEM_SEED], expected_public_key: &[u8], cipher_text: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET]>> {
    let key = decapsulation_key(seed);
    if !equal(&key.encapsulation_key().to_bytes(), expected_public_key) {
        return Err(Error::KeyMismatch);
    }
    let encoded: [u8; ML_KEM_CIPHERTEXT] = cipher_text.try_into().map_err(|_| Error::Input)?;
    let mut shared = key.decapsulate(&ml_kem_1024::Ciphertext::from(encoded));
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET]);
    secret.copy_from_slice(&shared);
    shared.zeroize();
    Ok(secret)
}
