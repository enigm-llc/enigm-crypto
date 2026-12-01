//! FrodoKEM-1344, standard (salted) form with AES matrix generation.
//!
//! The arithmetic is the authors' reference implementation in `vendor/frodokem`. This module
//! gives it AES through the `aes` crate, which uses the processor's AES instructions where
//! they exist, and the random bytes the caller supplies.

#![allow(unsafe_code)]

use core::cell::RefCell;
use core::ffi::{c_int, c_uchar, c_ulonglong};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

pub const PUBLIC_KEY: usize = 21520;
pub const PRIVATE_KEY: usize = 43088;
pub const CIPHERTEXT: usize = 21696;
pub const SHARED_SECRET: usize = 32;
/// Random bytes consumed by key generation and by encapsulation.
pub const KEYGEN_RANDOMNESS: usize = 112;
pub const ENCAPSULATION_RANDOMNESS: usize = 96;

const _: () = assert!(PUBLIC_KEY == crate::keys::FRODO_PUBLIC_KEY && KEYGEN_RANDOMNESS == crate::keys::FRODO_KEYGEN_RANDOMNESS);

extern "C" {
    fn crypto_kem_keypair_Frodo1344(pk: *mut c_uchar, sk: *mut c_uchar) -> c_int;
    fn crypto_kem_enc_Frodo1344(ct: *mut c_uchar, ss: *mut c_uchar, pk: *const c_uchar) -> c_int;
    fn crypto_kem_dec_Frodo1344(ss: *mut c_uchar, ct: *const c_uchar, sk: *const c_uchar) -> c_int;
}

thread_local! {
    /// The random bytes for the call in progress on this thread.
    static RANDOMNESS: RefCell<Option<Zeroizing<Vec<u8>>>> = const { RefCell::new(None) };
}

/// Runs `call` with `randomness` as the only output of the random source.
fn with_randomness<T>(randomness: &[u8], call: impl FnOnce() -> T) -> Result<T> {
    RANDOMNESS.with(|slot| *slot.borrow_mut() = Some(Zeroizing::new(randomness.to_vec())));
    let out = call();
    // The call must have taken the bytes exactly once.
    let unused = RANDOMNESS.with(|slot| slot.borrow_mut().take());
    if unused.is_some() {
        return Err(Error::Input);
    }
    Ok(out)
}

/// Random source seen by the reference code. It hands out the caller's bytes once and fails
/// on any other request.
///
/// # Safety
/// `out` must be valid for `length` bytes.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_frodo_randombytes(out: *mut c_uchar, length: c_ulonglong) -> c_int {
    let Some(bytes) = RANDOMNESS.with(|slot| slot.borrow_mut().take()) else {
        return 1;
    };
    if out.is_null() || bytes.len() as c_ulonglong != length {
        return 1;
    }
    // SAFETY: the caller guarantees `out` holds `length` bytes, which equals `bytes.len()`.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    0
}

/// The reference code reserves 176 bytes for a key schedule. Only the key is kept there; the
/// schedule is expanded for each call, which happens once per matrix.
///
/// # Safety
/// `key` must hold 16 bytes and `schedule` at least 16.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_frodo_aes128_load_schedule(key: *const u8, schedule: *mut u8) {
    // SAFETY: both pointers are valid for 16 bytes by the contract above.
    unsafe { core::ptr::copy_nonoverlapping(key, schedule, 16) };
}

/// AES-128 in ECB mode over whole blocks.
///
/// # Safety
/// `plaintext` and `ciphertext` must hold `length` bytes, a multiple of 16, and may be the
/// same buffer. `schedule` must come from `AES128_load_schedule`.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_frodo_aes128_ecb_enc_sch(plaintext: *const u8, length: usize, schedule: *const u8, ciphertext: *mut u8) {
    debug_assert!(length % 16 == 0);
    // SAFETY: valid for the stated lengths by the contract above.
    let key = unsafe { core::slice::from_raw_parts(schedule, 16) };
    let cipher = Aes128::new_from_slice(key).expect("a 16-byte key");
    if plaintext != ciphertext.cast_const() {
        // SAFETY: both buffers hold `length` bytes; `copy` allows them to overlap.
        unsafe { core::ptr::copy(plaintext, ciphertext, length) };
    }
    // SAFETY: `ciphertext` holds `length` bytes and nothing else refers to it during the call.
    let blocks = unsafe { core::slice::from_raw_parts_mut(ciphertext, length - length % 16) };
    let (blocks, _) = aes::Block::slice_as_chunks_mut(blocks);
    cipher.encrypt_blocks(blocks);
}

/// # Safety
/// `schedule` must hold at least 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_frodo_aes128_free_schedule(schedule: *mut u8) {
    // SAFETY: valid for 16 bytes by the contract above.
    unsafe { core::slice::from_raw_parts_mut(schedule, 16) }.zeroize();
}

/// Generates a key pair from 112 random bytes. Returns the public and the private key.
pub fn keypair(randomness: &[u8; KEYGEN_RANDOMNESS]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut public_key = vec![0u8; PUBLIC_KEY];
    let mut private_key = Zeroizing::new(vec![0u8; PRIVATE_KEY]);
    // SAFETY: both buffers have the sizes the reference code writes.
    let status = with_randomness(randomness, || unsafe {
        crypto_kem_keypair_Frodo1344(public_key.as_mut_ptr(), private_key.as_mut_ptr())
    })?;
    if status != 0 {
        return Err(Error::Input);
    }
    Ok((public_key, private_key))
}

/// Encapsulates to `public_key` with 96 random bytes. Returns the ciphertext and the secret.
pub fn encapsulate(public_key: &[u8], randomness: &[u8; ENCAPSULATION_RANDOMNESS]) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET]>)> {
    if public_key.len() != PUBLIC_KEY {
        return Err(Error::Input);
    }
    let mut cipher_text = vec![0u8; CIPHERTEXT];
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET]);
    // SAFETY: the buffers have the sizes the reference code reads and writes.
    let status = with_randomness(randomness, || unsafe {
        crypto_kem_enc_Frodo1344(cipher_text.as_mut_ptr(), secret.as_mut_ptr(), public_key.as_ptr())
    })?;
    if status != 0 {
        return Err(Error::Input);
    }
    Ok((cipher_text, secret))
}

/// Decapsulates. A ciphertext that was not made for this key gives an unrelated secret.
pub fn decapsulate(private_key: &[u8], cipher_text: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET]>> {
    if private_key.len() != PRIVATE_KEY || cipher_text.len() != CIPHERTEXT {
        return Err(Error::Input);
    }
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET]);
    // SAFETY: the buffers have the sizes the reference code reads and writes.
    let status = unsafe { crypto_kem_dec_Frodo1344(secret.as_mut_ptr(), cipher_text.as_ptr(), private_key.as_ptr()) };
    if status != 0 {
        return Err(Error::Input);
    }
    Ok(secret)
}
