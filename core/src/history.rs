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

/// The history keys a device holds for its account, and a rotation in progress.
pub struct Keyring {
    account_id: Vec<u8>,
    keys: std::collections::BTreeMap<u32, Zeroizing<[u8; 32]>>,
    current: u32,
    /// A key for the next epoch that the service has not confirmed yet.
    pending: Option<Zeroizing<[u8; 32]>>,
}

/// What a device sends when it rotates the history key.
pub struct Rotation {
    /// History key payload for the sessions to the other devices of the account.
    pub transfer: Vec<u8>,
    /// For the service: the check value of the new key and the link to the previous one.
    pub check: [u8; 32],
    pub link: Vec<u8>,
    pub new_epoch: u32,
}

fn key32(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(Error::Input);
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

impl Keyring {
    pub fn new(account_id: &[u8], epoch: u32, key: Zeroizing<[u8; 32]>) -> Self {
        Self { account_id: account_id.to_vec(), keys: [(epoch, key)].into(), current: epoch, pending: None }
    }

    pub fn current_epoch(&self) -> u32 {
        self.current
    }

    pub fn holds(&self, epoch: u32) -> bool {
        self.keys.contains_key(&epoch)
    }

    /// Fails once the keys have been erased.
    fn current_key(&self) -> Result<&[u8; 32]> {
        self.keys.get(&self.current).map(|key| &**key).ok_or(Error::State)
    }

    /// The capsule of a message under the newest key.
    pub fn wrap(&self, content_key: &[u8; 32], binding: &Binding, nonce: &[u8; 12]) -> Result<[u8; 64]> {
        if binding.account_id != self.account_id {
            return Err(Error::Input);
        }
        wrap(self.current_key()?, self.current, nonce, content_key, binding)
    }

    /// The content key of a capsule, if this device holds the key of its epoch.
    pub fn unwrap(&self, capsule: &[u8; 64], binding: &Binding) -> Result<Zeroizing<[u8; 32]>> {
        let epoch = u32::from_be_bytes([capsule[0], capsule[1], capsule[2], capsule[3]]);
        let key = self.keys.get(&epoch).ok_or(Error::Waiting)?;
        if binding.account_id != self.account_id {
            return Err(Error::Input);
        }
        key32(&unwrap(key, capsule, binding)?)
    }

    /// Step 1 of a rotation: the new key is held as pending until the service confirms.
    pub fn rotate(&mut self, new_key: Zeroizing<[u8; 32]>, transfer_nonce: &[u8; 12], link_nonce: &[u8; 12]) -> Result<Rotation> {
        let new_epoch = self.current.checked_add(1).ok_or(Error::State)?;
        let rotation = Rotation {
            transfer: rotation_transfer(&self.account_id, new_epoch, self.current_key()?, &new_key, transfer_nonce)?,
            check: check(&self.account_id, &new_key),
            link: link(&self.account_id, self.current, &new_key, self.current_key()?, link_nonce)?,
            new_epoch,
        };
        self.pending = Some(new_key);
        Ok(rotation)
    }

    /// A rotation another device of the account started. The transfer arrived on a session
    /// and opens only with the current history key.
    pub fn accept_transfer(&mut self, transfer: &[u8]) -> Result<()> {
        let (new_epoch, key) = open_rotation_transfer(&self.account_id, self.current_key()?, transfer)?;
        if Some(new_epoch) != self.current.checked_add(1) {
            return Err(Error::Rejected);
        }
        self.pending = Some(key32(&key)?);
        Ok(())
    }

    /// The service reports the account at `epoch` with this check value. The pending key is
    /// used from now on if it is the one the account moved to.
    pub fn confirm(&mut self, epoch: u32, check_value: &[u8; 32]) -> Result<()> {
        if epoch == self.current {
            return if crate::primitives::equal(&check(&self.account_id, self.current_key()?), check_value) { Ok(()) } else { Err(Error::Rejected) };
        }
        let pending = self.pending.as_ref().ok_or(Error::Waiting)?;
        if Some(epoch) != self.current.checked_add(1) {
            return Err(Error::Waiting);
        }
        if !crate::primitives::equal(&check(&self.account_id, pending), check_value) {
            return Err(Error::Rejected);
        }
        let key = self.pending.take().ok_or(Error::Waiting)?;
        self.keys.insert(epoch, key);
        self.current = epoch;
        Ok(())
    }

    /// Opens the key of `epoch` with the link the service stores and the key of `epoch + 1`.
    pub fn open_link(&mut self, epoch: u32, record: &[u8]) -> Result<()> {
        let newer = self.keys.get(&epoch.checked_add(1).ok_or(Error::Input)?).ok_or(Error::Waiting)?;
        let key = key32(&open_link(&self.account_id, epoch, newer, record)?)?;
        self.keys.insert(epoch, key);
        Ok(())
    }

    /// The current key for a device that is being added (section 10.4).
    pub fn device_transfer(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![2u8]);
        out.extend_from_slice(&u32be(self.current));
        out.extend_from_slice(self.current_key()?);
        Ok(out)
    }

    /// Only for a transfer that arrived on a session whose setup mixed in the linking secret.
    pub fn from_device_transfer(account_id: &[u8], transfer: &[u8]) -> Result<Self> {
        if transfer.len() != 37 || transfer[0] != 2 {
            return Err(Error::Input);
        }
        let epoch = u32::from_be_bytes([transfer[1], transfer[2], transfer[3], transfer[4]]);
        Ok(Self::new(account_id, epoch, key32(&transfer[5..])?))
    }

    /// Destroys the keys of epochs before `epoch`, after the account was emptied: nothing
    /// they protected exists any more.
    pub fn drop_before(&mut self, epoch: u32) {
        self.keys.retain(|held, _| *held >= epoch);
    }

    /// Destroys every key (section 10.5).
    pub fn erase(&mut self) {
        self.keys.clear();
        self.pending = None;
    }
}

impl Keyring {
    /// The record kept in the store.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![1u8]);
        out.extend_from_slice(&u32be(self.current));
        out.extend_from_slice(&u32be(self.keys.len() as u32));
        for (epoch, key) in &self.keys {
            out.extend_from_slice(&u32be(*epoch));
            out.extend_from_slice(&key[..]);
        }
        match &self.pending {
            Some(key) => {
                out.push(1);
                out.extend_from_slice(&key[..]);
            }
            None => out.push(0),
        }
        out
    }

    pub fn decode(account_id: &[u8], record: &[u8]) -> Result<Self> {
        let mut reader = crate::encoding::Reader::new(record);
        if reader.u8()? != 1 {
            return Err(Error::Input);
        }
        let current = reader.u32()?;
        let count = reader.u32()?;
        let mut keys = std::collections::BTreeMap::new();
        for _ in 0..count {
            let epoch = reader.u32()?;
            keys.insert(epoch, Zeroizing::new(reader.array()?));
        }
        let pending = match reader.u8()? {
            0 => None,
            1 => Some(Zeroizing::new(reader.array()?)),
            _ => return Err(Error::Input),
        };
        reader.finish()?;
        Ok(Self { account_id: account_id.to_vec(), keys, current, pending })
    }
}
