//! The sending side of a session (sections 7.4 to 7.6).

use zeroize::Zeroizing;

use crate::keys::{ReceiveKey, SetupKey};
use crate::packet::{Sections, State, Step};
use crate::primitives::seal;
use crate::session::{epoch, message_key, next_chain_key, packet_aad, step_secret, step_transcript};
use crate::{frodo, kem, setup, Error, Result};

pub const STEP_THRESHOLD_MIN: u32 = 45;
pub const STEP_THRESHOLD_MAX: u32 = 55;
pub const STEP_INTERVAL: u64 = 7 * 24 * 60 * 60 * 1000;

/// Random bytes a step consumes.
pub struct StepRandomness {
    pub ephemeral: Zeroizing<[u8; kem::X25519_KEY]>,
    pub ml_kem: Zeroizing<[u8; 32]>,
    /// Used by a deep step only.
    pub frodo: Zeroizing<[u8; frodo::ENCAPSULATION_RANDOMNESS]>,
}

pub struct Sender {
    pub sid: [u8; 16],
    pub epoch: u32,
    /// Index of the next packet in the epoch.
    pub n: u32,
    pub root: Zeroizing<[u8; 32]>,
    pub chain_key: Zeroizing<[u8; 32]>,
    /// Setup header and sealed part, attached until the service accepts a packet of epoch 0.
    pub setup: Option<(Vec<u8>, Vec<u8>)>,
    /// Packets of the previous epoch and the encoded step, attached until the service accepts
    /// a packet of this epoch.
    pub step: Option<(u32, Vec<u8>)>,
    pub epoch_started: u64,
    /// Packets after which a step is due, between 45 and 55.
    pub threshold: u32,
    /// Receive key the current epoch used; zero for the setup key's own keys.
    pub receive_key_id: [u8; 32],
}

pub struct Outgoing<'a> {
    /// The content hash of the message, or `None` for a packet that belongs to no message.
    pub content_hash: Option<&'a [u8; 64]>,
    pub recipient_device_id: &'a [u8; 16],
    pub state: Option<&'a State>,
    pub payload_type: u8,
    pub data: &'a [u8],
    pub nonce: [u8; 12],
}

fn check_threshold(threshold: u32) -> Result<()> {
    if (STEP_THRESHOLD_MIN..=STEP_THRESHOLD_MAX).contains(&threshold) {
        Ok(())
    } else {
        Err(Error::Input)
    }
}

impl Sender {
    /// Epoch 0 of a session that `setup::send` created.
    pub fn new(sent: setup::Sent, receive_key_id: [u8; 32], now: u64, threshold: u32) -> Result<Self> {
        check_threshold(threshold)?;
        let (root, chain_key) = epoch(&sent.root, &[], &sent.sid, 0, &sent.transcript);
        Ok(Self { sid: sent.sid, epoch: 0, n: 0, root, chain_key, setup: Some((sent.header, sent.sealed)), step: None, epoch_started: now, threshold, receive_key_id })
    }

    /// Whether a step is due, given the receiver's current valid receive key.
    pub fn step_due(&self, receive_key_id: &[u8; 32], now: u64) -> bool {
        self.n >= self.threshold || now.saturating_sub(self.epoch_started) >= STEP_INTERVAL || receive_key_id != &self.receive_key_id
    }

    /// Starts the next epoch. Not allowed before the service has accepted a packet that
    /// carries the setup or the step of the current one. `deep` adds FrodoKEM.
    pub fn step(&mut self, receive_key: &ReceiveKey, deep: Option<&SetupKey>, randomness: &StepRandomness, now: u64, threshold: u32) -> Result<()> {
        check_threshold(threshold)?;
        if self.setup.is_some() || self.step.is_some() {
            return Err(Error::State);
        }
        if !receive_key.owner.valid_at(now) || deep.is_some_and(|key| !key.owner.valid_at(now)) {
            return Err(Error::Input);
        }
        let number = self.epoch.checked_add(1).ok_or(Error::State)?;
        let ss_x = kem::x25519(&randomness.ephemeral, &receive_key.x25519)?;
        let (ml_kem_ct, ss_m) = kem::ml_kem_encapsulate(&receive_key.ml_kem, &randomness.ml_kem)?;
        let (deep, ss_f) = match deep {
            Some(key) => {
                let (frodo_ct, ss_f) = frodo::encapsulate(&key.frodo, &randomness.frodo)?;
                (Some((key.id()?, frodo_ct)), Some(ss_f))
            }
            None => (None, None),
        };
        let receive_key_id = receive_key.id()?;
        let step = Step { receive_key_id, ephemeral: kem::x25519_public_key(&randomness.ephemeral)?, ml_kem_ct, deep }.encode()?;
        let transcript = step_transcript(&self.sid, number, &step);
        let secret = step_secret(&ss_x[..], &ss_m[..], ss_f.as_ref().map(|secret| &secret[..]));
        let (root, chain_key) = epoch(&self.root, &secret, &self.sid, number, &transcript);
        self.root = root;
        self.chain_key = chain_key;
        self.step = Some((self.n, step));
        self.epoch = number;
        self.n = 0;
        self.epoch_started = now;
        self.threshold = threshold;
        self.receive_key_id = receive_key_id;
        Ok(())
    }

    /// Builds the next packet and advances the chain. The state must be stored before the
    /// packet leaves the device.
    pub fn packet(&mut self, outgoing: &Outgoing) -> Result<Vec<u8>> {
        let n = self.n;
        let next = n.checked_add(1).ok_or(Error::State)?;
        let mut packet = Sections {
            sid: &self.sid,
            epoch: self.epoch,
            n,
            setup: self.setup.as_ref().map(|(header, sealed)| (&header[..], &sealed[..])),
            step: self.step.as_ref().map(|(pn, step)| (*pn, &step[..])),
            state: outgoing.state,
            detached: outgoing.content_hash.is_none(),
        }
        .encode()?;
        let binding = match outgoing.content_hash {
            Some(hash) => hash.to_vec(),
            None => crate::session::detached_binding(outgoing.recipient_device_id),
        };
        let mut payload = Zeroizing::new(Vec::with_capacity(1 + outgoing.data.len()));
        payload.push(outgoing.payload_type);
        payload.extend_from_slice(outgoing.data);
        let key = message_key(&self.chain_key);
        let body = seal(&key[..], &outgoing.nonce, &packet_aad(&packet, &binding), &payload)?;
        packet.extend_from_slice(&outgoing.nonce);
        packet.extend_from_slice(&body);
        self.chain_key = next_chain_key(&self.chain_key);
        self.n = next;
        Ok(packet)
    }

    /// The service accepted, for this receiver, a packet of `epoch`.
    pub fn accepted(&mut self, epoch: u32) {
        if epoch == self.epoch {
            self.setup = None;
            self.step = None;
        }
    }
}
