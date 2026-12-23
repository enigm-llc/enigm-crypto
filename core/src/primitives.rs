//! HMAC, HKDF and AES-256-GCM over SHA-512.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Result};

const HASH_LEN: usize = 64;

/// Whether the processor has the instructions that section 14.4 requires. The AES library looks
/// for them too, and without them computes in software and says nothing.
pub fn has_aes_instructions() -> bool {
    #[cfg(target_arch = "aarch64")]
    let found = std::arch::is_aarch64_feature_detected!("aes");
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let found = std::arch::is_x86_feature_detected!("aes");
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64")))]
    let found = false;
    found
}

pub fn hmac(key: &[u8], message: &[u8]) -> Zeroizing<[u8; HASH_LEN]> {
    let mut mac = <Hmac<Sha512> as MacKeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; HASH_LEN]> {
    if salt.is_empty() {
        hmac(&[0u8; HASH_LEN], ikm)
    } else {
        hmac(salt, ikm)
    }
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    assert!(length <= 255 * HASH_LEN, "HKDF output too long");
    let mut out = Zeroizing::new(Vec::with_capacity(length + HASH_LEN));
    let mut block = Zeroizing::new(Vec::new());
    let mut counter = 1u8;
    while out.len() < length {
        let mut input = Zeroizing::new(Vec::with_capacity(block.len() + info.len() + 1));
        input.extend_from_slice(&block);
        input.extend_from_slice(info);
        input.push(counter);
        block = Zeroizing::new(hmac(prk, &input).to_vec());
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

pub fn kdf(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    hkdf_expand(&hkdf_extract(salt, ikm)[..], info, length)
}

pub fn key32(bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes[..32]);
    out
}

fn cipher(key: &[u8], nonce: &[u8]) -> Result<(Aes256Gcm, Nonce<aes_gcm::aes::cipher::consts::U12>)> {
    if key.len() != 32 || nonce.len() != 12 {
        return Err(Error::Input);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Input)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| Error::Input)?;
    Ok((cipher, nonce))
}

/// AES-256-GCM: ciphertext followed by the 16-byte tag.
pub fn seal(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher(key, nonce)?;
    cipher.encrypt(&nonce, Payload { msg: plaintext, aad }).map_err(|_| Error::Input)
}

pub fn open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (cipher, nonce) = cipher(key, nonce)?;
    if ciphertext.len() < 16 {
        return Err(Error::Rejected);
    }
    cipher.decrypt(&nonce, Payload { msg: ciphertext, aad }).map(Zeroizing::new).map_err(|_| Error::Rejected)
}

/// Constant-time comparison. Lengths are not secret.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
