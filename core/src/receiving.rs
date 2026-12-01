//! The receiving side of a session (section 7.7).

use zeroize::Zeroizing;

use crate::keys::{ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey};
use crate::packet::{Packet, State, Step};
use crate::primitives::{equal, open};
use crate::session::{detached_binding, epoch, message_key, next_chain_key, packet_aad, step_secret, step_transcript};
use crate::{frodo, kem, setup, Error, Result};

pub const STORED_KEYS: usize = 1000;
pub const STORED_KEY_LIFETIME: u64 = 30 * 24 * 60 * 60 * 1000;

pub struct StoredKey {
    pub epoch: u32,
    pub n: u32,
    pub key: Zeroizing<[u8; 32]>,
    pub stored_at: u64,
}

pub struct Receiver {
    pub sid: [u8; 16],
    pub epoch: u32,
    /// Index of the next packet expected in the epoch.
    pub next: u32,
    pub root: Zeroizing<[u8; 32]>,
    pub chain_key: Zeroizing<[u8; 32]>,
    /// Keys of packets that have not arrived yet.
    pub stored: Vec<StoredKey>,
}

/// Finds the receiver's private keys by identifier.
pub trait PrivateKeys {
    fn receive_key(&self, id: &[u8; 32]) -> Option<(&ReceiveKey, &ReceivePrivateKey)>;
    fn setup_key(&self, id: &[u8; 32]) -> Option<(&SetupKey, &SetupPrivateKey)>;
}

pub struct Received {
    pub payload_type: u8,
    pub data: Zeroizing<Vec<u8>>,
    pub state: Option<State>,
    /// Receive key the sender used if the packet started an epoch.
    pub stepped_with: Option<[u8; 32]>,
}

/// Chain position reached while a packet is tried. Committed only if the body opens.
struct Position {
    epoch: u32,
    next: u32,
    root: Option<Zeroizing<[u8; 32]>>,
    chain_key: Zeroizing<[u8; 32]>,
    skipped: Vec<(u32, u32, Zeroizing<[u8; 32]>)>,
}

impl Position {
    fn advance_to(&mut self, n: u32, room: usize) -> Result<Zeroizing<[u8; 32]>> {
        if n < self.next || (n - self.next) as usize > room.saturating_sub(self.skipped.len()) {
            return Err(Error::Rejected);
        }
        while self.next < n {
            self.skipped.push((self.epoch, self.next, message_key(&self.chain_key)));
            self.chain_key = next_chain_key(&self.chain_key);
            self.next += 1;
        }
        let key = message_key(&self.chain_key);
        self.chain_key = next_chain_key(&self.chain_key);
        self.next += 1;
        Ok(key)
    }
}

/// The private keys a step names are used for as long as the device still holds them.
fn step_secrets(step: &Step, keys: &dyn PrivateKeys) -> Result<Zeroizing<Vec<u8>>> {
    let (key, private) = keys.receive_key(&step.receive_key_id).ok_or(Error::Rejected)?;
    if !equal(&key.id()?, &step.receive_key_id) {
        return Err(Error::KeyMismatch);
    }
    if !equal(&kem::x25519_public_key(&private.x25519)?, &key.x25519) {
        return Err(Error::KeyMismatch);
    }
    let ss_x = kem::x25519(&private.x25519, &step.ephemeral)?;
    let ss_m = kem::ml_kem_decapsulate(&private.ml_kem, &key.ml_kem, &step.ml_kem_ct)?;
    let ss_f = match &step.deep {
        Some((setup_key_id, frodo_ct)) => {
            let (key, private) = keys.setup_key(setup_key_id).ok_or(Error::Rejected)?;
            let (public_key, private_key) = frodo::keypair(&private.frodo)?;
            if !equal(&key.id()?, setup_key_id) || !equal(&public_key, &key.frodo) {
                return Err(Error::KeyMismatch);
            }
            Some(frodo::decapsulate(&private_key, frodo_ct)?)
        }
        None => None,
    };
    Ok(step_secret(&ss_x[..], &ss_m[..], ss_f.as_ref().map(|secret| &secret[..])))
}

impl Receiver {
    /// Epoch 0 of a session whose setup has been accepted.
    pub fn new(accepted: &setup::Accepted) -> Self {
        let (root, chain_key) = epoch(&accepted.root, &[], &accepted.sid, 0, &accepted.transcript);
        Self { sid: accepted.sid, epoch: 0, next: 0, root, chain_key, stored: Vec::new() }
    }

    /// Drops stored keys that are older than their lifetime.
    pub fn expire(&mut self, now: u64) {
        self.stored.retain(|stored| now.saturating_sub(stored.stored_at) < STORED_KEY_LIFETIME);
    }

    /// Opens a packet. `content_hash` is the hash of the message object the packet came with,
    /// or `None` for a packet that the service delivered on its own.
    ///
    /// `Error::Waiting` means the packet belongs to an epoch this side cannot reach yet.
    /// Any error leaves the session unchanged.
    pub fn receive(&mut self, packet: &Packet, content_hash: Option<&[u8; 64]>, own_device_id: &[u8; 16], keys: &dyn PrivateKeys, now: u64) -> Result<Received> {
        if !equal(&packet.sid, &self.sid[..8]) || packet.detached != content_hash.is_none() {
            return Err(Error::Rejected);
        }
        self.expire(now);
        let binding = match content_hash {
            Some(hash) => hash.to_vec(),
            None => detached_binding(own_device_id),
        };
        let aad = packet_aad(packet.header, &binding);
        let finish = |key: &[u8; 32]| -> Result<(u8, Zeroizing<Vec<u8>>)> {
            let payload = open(key, &packet.nonce, &aad, packet.body)?;
            let (payload_type, data) = payload.split_first().ok_or(Error::Rejected)?;
            Ok((*payload_type, Zeroizing::new(data.to_vec())))
        };

        if let Some(index) = self.stored.iter().position(|stored| stored.epoch == packet.epoch && stored.n == packet.n) {
            let (payload_type, data) = finish(&self.stored[index].key)?;
            self.stored.swap_remove(index);
            return Ok(Received { payload_type, data, state: packet.state.clone(), stepped_with: None });
        }

        let room = STORED_KEYS - self.stored.len().min(STORED_KEYS);
        let mut position = Position { epoch: self.epoch, next: self.next, root: None, chain_key: self.chain_key.clone(), skipped: Vec::new() };
        let mut stepped_with = None;
        if packet.epoch == self.epoch {
            // Same epoch: the chain moves forward below.
        } else if packet.epoch == self.epoch.checked_add(1).ok_or(Error::Rejected)? {
            let Some((pn, step)) = &packet.step else {
                return Err(Error::Waiting);
            };
            // Keys of the packets of this epoch that are still on their way.
            if *pn < position.next {
                return Err(Error::Rejected);
            }
            if *pn > position.next {
                let last = position.advance_to(*pn - 1, room)?;
                position.skipped.push((self.epoch, *pn - 1, last));
            }
            let secret = step_secrets(step, keys)?;
            let transcript = step_transcript(&self.sid, packet.epoch, packet.step_bytes);
            let (root, chain_key) = epoch(&self.root, &secret, &self.sid, packet.epoch, &transcript);
            position.epoch = packet.epoch;
            position.next = 0;
            position.root = Some(root);
            position.chain_key = chain_key;
            stepped_with = Some(step.receive_key_id);
        } else if packet.epoch > self.epoch {
            return Err(Error::Waiting);
        } else {
            return Err(Error::Rejected);
        }
        let key = position.advance_to(packet.n, room)?;
        if position.skipped.len() > room {
            return Err(Error::Rejected);
        }
        let (payload_type, data) = finish(&key)?;

        self.epoch = position.epoch;
        self.next = position.next;
        self.chain_key = position.chain_key;
        if let Some(root) = position.root {
            self.root = root;
        }
        self.stored.extend(position.skipped.into_iter().map(|(epoch, n, key)| StoredKey { epoch, n, key, stored_at: now }));
        Ok(Received { payload_type, data, state: packet.state.clone(), stepped_with })
    }
}

const RECORD_VERSION: u8 = 1;

impl Receiver {
    /// The record kept in the store.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![RECORD_VERSION]);
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.next.to_be_bytes());
        out.extend_from_slice(&self.root[..]);
        out.extend_from_slice(&self.chain_key[..]);
        out.extend_from_slice(&(self.stored.len() as u32).to_be_bytes());
        for stored in &self.stored {
            out.extend_from_slice(&stored.epoch.to_be_bytes());
            out.extend_from_slice(&stored.n.to_be_bytes());
            out.extend_from_slice(&stored.key[..]);
            out.extend_from_slice(&stored.stored_at.to_be_bytes());
        }
        out
    }

    pub fn decode(record: &[u8]) -> Result<Self> {
        let mut reader = crate::encoding::Reader::new(record);
        if reader.u8()? != RECORD_VERSION {
            return Err(Error::Input);
        }
        let sid = reader.array()?;
        let epoch = reader.u32()?;
        let next = reader.u32()?;
        let root = Zeroizing::new(reader.array()?);
        let chain_key = Zeroizing::new(reader.array()?);
        let count = reader.u32()? as usize;
        if count > STORED_KEYS {
            return Err(Error::Input);
        }
        let mut stored = Vec::with_capacity(count);
        for _ in 0..count {
            stored.push(StoredKey { epoch: reader.u32()?, n: reader.u32()?, key: Zeroizing::new(reader.array()?), stored_at: reader.u64()? });
        }
        reader.finish()?;
        Ok(Self { sid, epoch, next, root, chain_key, stored })
    }
}
