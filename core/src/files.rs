//! Attachment streams (section 9).

use zeroize::Zeroizing;

use crate::encoding::{frame, hash, hash32, label};
use crate::padding::padded_length;
use crate::primitives::{equal, hkdf_expand, hkdf_extract, open, seal};
use crate::{Error, Result, SUITE};

pub const CHUNK: usize = 65536;
const TAG: usize = 16;
pub const HEADER: usize = 55;

pub fn header(file_id: &[u8; 16], salt: &[u8; 32]) -> [u8; HEADER] {
    let mut out = [0u8; HEADER];
    out[0] = 1;
    out[1..3].copy_from_slice(&SUITE.to_be_bytes());
    out[3..19].copy_from_slice(file_id);
    out[19..51].copy_from_slice(salt);
    out[51..].copy_from_slice(&(CHUNK as u32).to_be_bytes());
    out
}

struct Keys {
    header_hash: [u8; 64],
    stream: Zeroizing<Vec<u8>>,
    commitment: Zeroizing<Vec<u8>>,
}

fn keys(file_key: &[u8; 32], header: &[u8; HEADER]) -> Keys {
    let header_hash = hash(&frame(&[&label("file header"), header]));
    let prk = hkdf_extract(&header[19..51], file_key);
    Keys {
        header_hash,
        stream: hkdf_expand(&prk[..], &frame(&[&label("file stream"), &header_hash]), 32),
        commitment: hkdf_expand(&prk[..], &frame(&[&label("file commit"), &header_hash]), 32),
    }
}

fn nonce(index: u64, last: bool) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = last as u8;
    out[4..].copy_from_slice(&index.to_be_bytes());
    out
}

pub struct Encrypted {
    pub commitment: [u8; 32],
    pub chunks: Vec<Vec<u8>>,
    pub chunk_list: Vec<u8>,
    pub file_hash: [u8; 64],
}

fn file_hash(header: &[u8; HEADER], commitment: &[u8], chunk_list: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("file"), header, commitment, chunk_list]))
}

pub fn encrypt(file_key: &[u8; 32], header: &[u8; HEADER], data: &[u8]) -> Result<Encrypted> {
    let keys = keys(file_key, header);
    let mut stream = Zeroizing::new(Vec::with_capacity(padded_length(8 + data.len())));
    stream.extend_from_slice(&(data.len() as u64).to_be_bytes());
    stream.extend_from_slice(data);
    let total = padded_length(stream.len());
    stream.resize(total, 0);
    let aad = frame(&[&label("file chunk"), &keys.header_hash, &keys.commitment]);
    let count = stream.len().div_ceil(CHUNK);
    let mut chunks = Vec::with_capacity(count);
    let mut chunk_list = Vec::with_capacity(32 * count);
    for (index, piece) in stream.chunks(CHUNK).enumerate() {
        let chunk = seal(&keys.stream, &nonce(index as u64, index + 1 == count), &aad, piece)?;
        chunk_list.extend_from_slice(&hash32(&chunk));
        chunks.push(chunk);
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&keys.commitment);
    Ok(Encrypted { commitment, file_hash: file_hash(header, &commitment, &chunk_list), chunks, chunk_list })
}

pub fn decrypt(file_key: &[u8; 32], header: &[u8; HEADER], commitment: &[u8], chunks: &[Vec<u8>], chunk_list: &[u8], expected_hash: &[u8]) -> Result<Vec<u8>> {
    let keys = keys(file_key, header);
    if !equal(&keys.commitment, commitment) || !equal(&file_hash(header, commitment, chunk_list), expected_hash) {
        return Err(Error::Rejected);
    }
    if chunks.is_empty() || chunk_list.len() != 32 * chunks.len() {
        return Err(Error::Input);
    }
    let aad = frame(&[&label("file chunk"), &keys.header_hash, &keys.commitment]);
    let mut stream = Zeroizing::new(Vec::new());
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        if !equal(&hash32(chunk), &chunk_list[32 * index..32 * index + 32]) {
            return Err(Error::Rejected);
        }
        if !last && chunk.len() != CHUNK + TAG {
            return Err(Error::Input);
        }
        stream.extend_from_slice(&open(&keys.stream, &nonce(index as u64, last), &aad, chunk)?);
    }
    if stream.len() < 8 {
        return Err(Error::Input);
    }
    let length = u64::from_be_bytes(stream[..8].try_into().expect("eight bytes")) as usize;
    let end = 8usize.checked_add(length).ok_or(Error::Input)?;
    if end > stream.len() || padded_length(end) != stream.len() || stream[end..].iter().any(|byte| *byte != 0) {
        return Err(Error::Input);
    }
    Ok(stream[8..end].to_vec())
}
