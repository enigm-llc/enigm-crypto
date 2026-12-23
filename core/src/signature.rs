//! Hybrid signatures of suite EC-PQAI-1 (section 3.1): Ed25519 and ML-DSA-87, both required.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_kem::array::Array;
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{frame, hash, label};
use crate::primitives::equal;
use crate::{Error, Result, SUITE};

pub const ED25519_SEED: usize = 32;
pub const ED25519_PUBLIC_KEY: usize = 32;
pub const ED25519_SIGNATURE: usize = 64;
pub const ML_DSA_SEED: usize = 32;
pub const ML_DSA_PUBLIC_KEY: usize = 2592;
pub const ML_DSA_SIGNATURE: usize = 4627;
pub const PUBLIC_KEY: usize = ED25519_PUBLIC_KEY + ML_DSA_PUBLIC_KEY;
pub const SIGNATURE: usize = ED25519_SIGNATURE + ML_DSA_SIGNATURE;

const CONTEXT: &[u8] = b"EC-PQAI v1";

pub struct PrivateKey {
    pub ed25519: Zeroizing<[u8; ED25519_SEED]>,
    pub ml_dsa: Zeroizing<[u8; ML_DSA_SEED]>,
}

fn ml_dsa_key(seed: &[u8; ML_DSA_SEED]) -> SigningKey<MlDsa87> {
    let mut seed = Zeroizing::new(Array::from(*seed));
    let key = SigningKey::<MlDsa87>::from_seed(&seed);
    seed.zeroize();
    key
}

/// The identity public key: Ed25519 key followed by the ML-DSA-87 key.
pub fn public_key(key: &PrivateKey) -> Result<Vec<u8>> {
    let mut out = enigm_crypto_native::ed25519_public_key(&key.ed25519[..]).map_err(|_| Error::Input)?.to_vec();
    out.extend_from_slice(&ml_dsa_key(&key.ml_dsa).verifying_key().encode());
    Ok(out)
}

pub fn identity_key_id(public_key: &[u8]) -> Result<[u8; 32]> {
    if public_key.len() != PUBLIC_KEY {
        return Err(Error::Input);
    }
    let (ed25519, ml_dsa) = public_key.split_at(ED25519_PUBLIC_KEY);
    Ok(crate::encoding::hash32(&frame(&[&label("identity"), &SUITE.to_be_bytes(), ed25519, ml_dsa])))
}

/// What both algorithms sign for a message and a purpose.
pub fn transcript(purpose: &[u8], message: &[u8]) -> Vec<u8> {
    frame(&[&label("signature"), &SUITE.to_be_bytes(), purpose, &hash(message)])
}

/// `randomness` hedges the ML-DSA signature.
pub fn sign(key: &PrivateKey, expected_public_key: &[u8], purpose: &[u8], message: &[u8], randomness: &[u8; 32]) -> Result<Vec<u8>> {
    if !equal(&public_key(key)?, expected_public_key) {
        return Err(Error::KeyMismatch);
    }
    let t = transcript(purpose, message);
    let mut out = enigm_crypto_native::ed25519_sign(&key.ed25519[..], &t).map_err(|_| Error::Input)?.to_vec();
    let mut rnd = Zeroizing::new(Array::from(*randomness));
    // FIPS 204 Algorithm 2: M' = 0 ‖ |ctx| ‖ ctx ‖ M.
    let prefix = [0u8, CONTEXT.len() as u8];
    let signature = ml_dsa_key(&key.ml_dsa).expanded_key().sign_internal(&[&prefix, CONTEXT, &t], &rnd);
    rnd.zeroize();
    out.extend_from_slice(&signature.encode());
    Ok(out)
}

/// True only if both signatures verify.
pub fn verify(public_key: &[u8], purpose: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY || signature.len() != SIGNATURE {
        return false;
    }
    let t = transcript(purpose, message);
    let (ed_key, ml_key) = public_key.split_at(ED25519_PUBLIC_KEY);
    let (ed_sig, ml_sig) = signature.split_at(ED25519_SIGNATURE);
    let Ok(encoded_key) = EncodedVerifyingKey::<MlDsa87>::try_from(ml_key) else {
        return false;
    };
    let Ok(encoded_signature) = EncodedSignature::<MlDsa87>::try_from(ml_sig) else {
        return false;
    };
    let Some(ml_signature) = Signature::<MlDsa87>::decode(&encoded_signature) else {
        return false;
    };
    let ed_ok = enigm_crypto_native::ed25519_verify_cofactorless(ed_key, &t, ed_sig);
    let ml_ok = VerifyingKey::<MlDsa87>::decode(&encoded_key).verify_with_context(&t, CONTEXT, &ml_signature);
    ed_ok & ml_ok
}
