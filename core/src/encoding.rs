//! Integers, framing, labels and hashes (section 2).

use sha2::{Digest, Sha512};

pub fn u32be(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

/// A `u32` length followed by the bytes.
pub fn vec(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn frame(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|part| 4 + part.len()).sum());
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

pub fn label(purpose: &str) -> Vec<u8> {
    let mut out = b"EC-PQAI v1 ".to_vec();
    out.extend_from_slice(purpose.as_bytes());
    out
}

pub fn hash(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

pub fn hash32(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash(data)[..32]);
    out
}

pub fn hash16(data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash(data)[..16]);
    out
}
