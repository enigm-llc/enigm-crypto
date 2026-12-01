//! History keys and capsules (section 10).

use zeroize::Zeroizing;

use crate::encoding::{frame, hash32, label, u32be};
use crate::primitives::{kdf, open, seal};
use crate::{Error, Result};

/// What a capsule is bound to.
pub struct Binding<'a> {
    pub account_id: &'a [u8],
    pub conversation_id: &'a [u8],
    pub message_id: &'a [u8; 16],
    pub sender_account_id: &'a [u8],
    pub sender_device_id: &'a [u8; 16],
    pub content_hash: &'a [u8; 64],
}

fn context(binding: &Binding, epoch: u32) -> Vec<u8> {
    frame(&[
        &label("capsule"), binding.account_id, &u32be(epoch), binding.conversation_id, binding.message_id,
        binding.sender_account_id, binding.sender_device_id, binding.content_hash,
    ])
}

/// A 64-byte capsule.
pub fn wrap(history_key: &[u8; 32], epoch: u32, nonce: &[u8; 12], content_key: &[u8; 32], binding: &Binding) -> Result<[u8; 64]> {
    let ctx = context(binding, epoch);
    let wrapped = seal(&kdf(&ctx, history_key, b"wrap", 32), nonce, &ctx, content_key)?;
    let mut out = [0u8; 64];
    out[..4].copy_from_slice(&u32be(epoch));
    out[4..16].copy_from_slice(nonce);
    out[16..].copy_from_slice(&wrapped);
    Ok(out)
}

pub fn unwrap(history_key: &[u8; 32], capsule: &[u8; 64], binding: &Binding) -> Result<Zeroizing<Vec<u8>>> {
    let epoch = u32::from_be_bytes([capsule[0], capsule[1], capsule[2], capsule[3]]);
    let ctx = context(binding, epoch);
    open(&kdf(&ctx, history_key, b"wrap", 32), &capsule[4..16], &ctx, &capsule[16..])
}

pub fn check(account_id: &[u8], history_key: &[u8; 32]) -> [u8; 32] {
    hash32(&frame(&[&label("history check"), account_id, history_key]))
}

/// Lets the holder of the key of `epoch + 1` open the key of `epoch`.
pub fn link(account_id: &[u8], epoch: u32, newer_key: &[u8; 32], older_key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>> {
    let ctx = frame(&[&label("history link"), account_id, &u32be(epoch)]);
    let mut out = nonce.to_vec();
    out.extend_from_slice(&seal(&kdf(&ctx, newer_key, b"link", 32), nonce, &ctx, older_key)?);
    Ok(out)
}

pub fn open_link(account_id: &[u8], epoch: u32, newer_key: &[u8; 32], record: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if record.len() != 60 {
        return Err(Error::Input);
    }
    let ctx = frame(&[&label("history link"), account_id, &u32be(epoch)]);
    open(&kdf(&ctx, newer_key, b"link", 32), &record[..12], &ctx, &record[12..])
}

pub fn rotation_transfer(account_id: &[u8], new_epoch: u32, current_key: &[u8; 32], new_key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>> {
    let ctx = frame(&[&label("history next"), account_id, &u32be(new_epoch)]);
    let mut out = vec![1u8];
    out.extend_from_slice(&u32be(new_epoch));
    out.extend_from_slice(nonce);
    out.extend_from_slice(&seal(&kdf(&ctx, current_key, b"next", 32), nonce, &ctx, new_key)?);
    Ok(out)
}

pub fn open_rotation_transfer(account_id: &[u8], current_key: &[u8; 32], transfer: &[u8]) -> Result<(u32, Zeroizing<Vec<u8>>)> {
    if transfer.len() != 65 || transfer[0] != 1 {
        return Err(Error::Input);
    }
    let new_epoch = u32::from_be_bytes([transfer[1], transfer[2], transfer[3], transfer[4]]);
    let ctx = frame(&[&label("history next"), account_id, &u32be(new_epoch)]);
    Ok((new_epoch, open(&kdf(&ctx, current_key, b"next", 32), &transfer[5..17], &ctx, &transfer[17..])?))
}
