//! Length padding (section 3.4).

use crate::{Error, Result};

/// Padmé, defined from 64 bytes.
pub fn padme(n: usize) -> usize {
    debug_assert!(n >= 64);
    let e = usize::BITS - 1 - n.leading_zeros();
    let s = u32::BITS - e.leading_zeros();
    let mask = (1usize << (e - s)) - 1;
    (n + mask) & !mask
}

pub fn padded_length(n: usize) -> usize {
    if n < 64 { 64 } else { padme(n) }
}

pub fn pad(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(padded_length(4 + data.len()));
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(padded_length(out.len()), 0);
    out
}

pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    if padded.len() < 64 {
        return Err(Error::Input);
    }
    let length = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = 4usize.checked_add(length).ok_or(Error::Input)?;
    if end > padded.len() || padded_length(end) != padded.len() {
        return Err(Error::Input);
    }
    if padded[end..].iter().fold(0u8, |acc, byte| acc | byte) != 0 {
        return Err(Error::Input);
    }
    Ok(&padded[4..end])
}
