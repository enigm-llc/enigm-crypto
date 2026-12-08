//! Key schedule of a session (sections 7.2, 7.4 and 7.5).
//!
//! Key encapsulation and signatures happen elsewhere. This module takes the shared secrets
//! and the encoded structures.

use zeroize::Zeroizing;

use crate::encoding::{frame, hash, hash16, label, u32be};
use crate::primitives::{hkdf_expand, hkdf_extract, hmac, kdf, key32};

pub fn setup_transcript(header: &[u8], recipient_account_id: &[u8], recipient_device_id: &[u8], recipient_identity_key_id: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("setup"), header, recipient_account_id, recipient_device_id, recipient_identity_key_id]))
}

pub struct SetupKeys {
    pub seal_key: Zeroizing<[u8; 32]>,
    pub sid: [u8; 16],
    pub root: Zeroizing<[u8; 32]>,
}

/// Seal key, session identifier and root of a setup. `psk` is empty unless one is mixed in.
pub fn setup_keys(th: &[u8; 64], ss_x: &[u8], ss_m: &[u8], ss_f: &[u8], claims: &[u8], psk: &[u8]) -> SetupKeys {
    let ikm = Zeroizing::new(frame(&[ss_x, ss_m, ss_f, psk]));
    let prk = hkdf_extract(th, &ikm);
    SetupKeys {
        seal_key: key32(&hkdf_expand(&prk[..], &frame(&[&label("setup seal")]), 32)),
        sid: hash16(&frame(&[&label("session"), th])),
        root: key32(&hkdf_expand(&prk[..], &frame(&[&label("session root"), &hash(claims)]), 32)),
    }
}

/// Root and first chain key of an epoch.
pub fn epoch(root: &[u8; 32], secret: &[u8], sid: &[u8; 16], number: u32, transcript: &[u8; 64]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let out = kdf(root, secret, &frame(&[&label("epoch"), sid, &u32be(number), transcript]), 64);
    (key32(&out[..32]), key32(&out[32..]))
}

pub fn step_transcript(sid: &[u8; 16], number: u32, step: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("step"), sid, &u32be(number), step]))
}

pub fn step_secret(ss_x: &[u8], ss_m: &[u8], ss_f: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match ss_f {
        Some(ss_f) => frame(&[ss_x, ss_m, ss_f]),
        None => frame(&[ss_x, ss_m]),
    })
}

pub fn message_key(chain_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    key32(&hmac(chain_key, &[1])[..])
}

pub fn next_chain_key(chain_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    key32(&hmac(chain_key, &[2])[..])
}

/// `header` is every byte of the packet before the nonce.
pub fn packet_aad(header: &[u8], binding: &[u8]) -> Vec<u8> {
    frame(&[&label("packet"), &hash(header), binding])
}

pub fn detached_binding(recipient_device_id: &[u8; 16]) -> Vec<u8> {
    frame(&[&label("detached"), recipient_device_id])
}
