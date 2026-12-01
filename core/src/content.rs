//! Message objects (section 8.2).

use zeroize::Zeroizing;

use crate::encoding::{frame, hash, label, vec};
use crate::padding::{pad, unpad};
use crate::primitives::{equal, hkdf_expand, hkdf_extract, open, seal};
use crate::{Error, Result, SUITE};

pub struct MessageHeader<'a> {
    pub conversation_id: &'a [u8],
    pub message_id: &'a [u8; 16],
    pub sender_account_id: &'a [u8],
    pub sender_device_id: &'a [u8; 16],
    pub retention: u8,
    pub nonce: &'a [u8; 12],
}

impl MessageHeader<'_> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend_from_slice(&SUITE.to_be_bytes());
        out.extend_from_slice(&vec(self.conversation_id));
        out.extend_from_slice(self.message_id);
        out.extend_from_slice(&vec(self.sender_account_id));
        out.extend_from_slice(self.sender_device_id);
        out.push(self.retention);
        out.extend_from_slice(self.nonce);
        out
    }
}

struct Keys {
    header_hash: [u8; 64],
    enc: Zeroizing<Vec<u8>>,
    commitment: Zeroizing<Vec<u8>>,
}

fn keys(content_key: &[u8], header: &[u8]) -> Result<Keys> {
    if content_key.len() != 32 {
        return Err(Error::Input);
    }
    let header_hash = hash(&frame(&[&label("content header"), header]));
    let prk = hkdf_extract(&label("content key"), content_key);
    Ok(Keys {
        header_hash,
        enc: hkdf_expand(&prk[..], &frame(&[b"enc", &header_hash]), 32),
        commitment: hkdf_expand(&prk[..], &frame(&[b"commit", &header_hash]), 32),
    })
}

pub fn encode_content(content_type: u16, sent_at: u64, body: &[u8]) -> Vec<u8> {
    let mut out = content_type.to_be_bytes().to_vec();
    out.extend_from_slice(&sent_at.to_be_bytes());
    out.extend_from_slice(&vec(body));
    out
}

/// Returns the commitment and the ciphertext.
pub fn encrypt(content_key: &[u8], header: &MessageHeader, content: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let keys = keys(content_key, &header.encode())?;
    let aad = frame(&[&label("content"), &keys.header_hash, &keys.commitment]);
    let ciphertext = seal(&keys.enc, header.nonce, &aad, &pad(content))?;
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&keys.commitment);
    Ok((commitment, ciphertext))
}

pub fn content_hash(header: &MessageHeader, commitment: &[u8], ciphertext: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("content hash"), &header.encode(), commitment, ciphertext]))
}

pub fn decrypt(content_key: &[u8], header: &MessageHeader, commitment: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let keys = keys(content_key, &header.encode())?;
    if !equal(&keys.commitment, commitment) {
        return Err(Error::Rejected);
    }
    let aad = frame(&[&label("content"), &keys.header_hash, &keys.commitment]);
    let padded = open(&keys.enc, header.nonce, &aad, ciphertext)?;
    Ok(unpad(&padded)?.to_vec())
}
