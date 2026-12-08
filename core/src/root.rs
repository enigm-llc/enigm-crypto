//! Root keys (section 13.4): Ed25519, ML-DSA-87 and SLH-DSA-SHA2-256s, all three required.

use slh_dsa::{Sha2_256s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::signature;
use crate::{Error, Result};

pub const SLH_DSA_PUBLIC_KEY: usize = 64;
pub const SLH_DSA_SIGNATURE: usize = 29792;
pub const PUBLIC_KEY: usize = signature::PUBLIC_KEY + SLH_DSA_PUBLIC_KEY;
pub const SIGNATURE: usize = signature::SIGNATURE + SLH_DSA_SIGNATURE;

const CONTEXT: &[u8] = b"EC-PQAI v1";

pub struct PrivateKey {
    pub hybrid: signature::PrivateKey,
    /// Secret seed, PRF key and public seed of FIPS 205, 32 bytes each.
    pub slh_dsa: Zeroizing<[u8; 96]>,
}

fn slh_key(seed: &[u8; 96]) -> SigningKey<Sha2_256s> {
    SigningKey::<Sha2_256s>::slh_keygen_internal(&seed[..32], &seed[32..64], &seed[64..])
}

/// Identity public key followed by the SLH-DSA public key.
pub fn public_key(key: &PrivateKey) -> Result<Vec<u8>> {
    let mut out = signature::public_key(&key.hybrid)?;
    let signing = slh_key(&key.slh_dsa);
    let verifying: &VerifyingKey<Sha2_256s> = signing.as_ref();
    out.extend_from_slice(&verifying.to_bytes());
    Ok(out)
}

/// Three signatures over the same transcript. `randomness` hedges ML-DSA; SLH-DSA signs
/// deterministically.
pub fn sign(key: &PrivateKey, expected_public_key: &[u8], purpose: &[u8], message: &[u8], randomness: &[u8; 32]) -> Result<Vec<u8>> {
    if expected_public_key.len() != PUBLIC_KEY || !crate::primitives::equal(&public_key(key)?, expected_public_key) {
        return Err(Error::KeyMismatch);
    }
    let mut out = signature::sign(&key.hybrid, &expected_public_key[..signature::PUBLIC_KEY], purpose, message, randomness)?;
    let transcript = signature::transcript(purpose, message);
    let signed = slh_key(&key.slh_dsa).try_sign_with_context(&transcript, CONTEXT, None).map_err(|_| Error::Input)?;
    out.extend_from_slice(&signed.to_bytes());
    Ok(out)
}

/// SLH-DSA-SHA2-256s verification of FIPS 205 with a context string.
pub fn slh_dsa_verify(public_key: &[u8], message: &[u8], context: &[u8], signed: &[u8]) -> bool {
    let Ok(verifying) = VerifyingKey::<Sha2_256s>::try_from(public_key) else {
        return false;
    };
    let Ok(signed) = Signature::<Sha2_256s>::try_from(signed) else {
        return false;
    };
    verifying.try_verify_with_context(message, context, &signed).is_ok()
}

/// True only if the three signatures verify.
pub fn verify(public_key: &[u8], purpose: &[u8], message: &[u8], signed: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY || signed.len() != SIGNATURE {
        return false;
    }
    let (hybrid_key, slh_key) = public_key.split_at(signature::PUBLIC_KEY);
    let (hybrid_signature, slh_signature) = signed.split_at(signature::SIGNATURE);
    let hybrid_ok = signature::verify(hybrid_key, purpose, message, hybrid_signature);
    let slh_ok = slh_dsa_verify(slh_key, &signature::transcript(purpose, message), CONTEXT, slh_signature);
    hybrid_ok & slh_ok
}
