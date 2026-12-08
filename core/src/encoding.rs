//! Integers, framing, labels and hashes (section 2).

use sha2::{Digest, Sha512};

use crate::{Error, Result};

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

/// Strict reader for the structures of the specification.
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        if self.data.len() < length {
            return Err(Error::Input);
        }
        let (head, rest) = self.data.split_at(length);
        self.data = rest;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A `u32` length within the bounds, followed by that many bytes.
    pub fn vec(&mut self, min: usize, max: usize) -> Result<&'a [u8]> {
        let length = self.u32()? as usize;
        if length < min || length > max {
            return Err(Error::Input);
        }
        self.bytes(length)
    }

    pub fn remaining(&self) -> usize {
        self.data.len()
    }

    /// Trailing bytes are an error.
    pub fn finish(self) -> Result<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Error::Input)
        }
    }
}

/// The parts of a `frame`. The whole input must be used.
pub fn unframe(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut reader = Reader::new(data);
    let mut parts = Vec::new();
    while reader.remaining() > 0 {
        parts.push(reader.vec(0, usize::MAX)?);
    }
    Ok(parts)
}
