//! Session setup (sections 7.2 and 7.3).
//!
//! The sender encapsulates to the receiver's keys with X25519, ML-KEM-1024 and FrodoKEM-1344,
//! signs the transcript and its view of both device lists, and seals the signature. The
//! receiver opens the setup first and learns who claims to have sent it; the root is released
//! only once the signature has been verified under that device's identity key.
//!
//! Device lists, policy and the record of accepted transcripts belong to the caller.

use zeroize::Zeroizing;

use crate::encoding::{frame, vec, Reader};
use crate::keys::{Owner, ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey, ACCOUNT_ID_MAX, ACCOUNT_ID_MIN, CLOCK_TOLERANCE, DEVICE_ID};
use crate::primitives::{equal, open, seal};
use crate::session::{setup_keys, setup_transcript};
use crate::{frodo, kem, signature, Error, Result, SUITE};

pub const VERSION: u8 = 1;
pub const HEADER: usize = 1 + 2 + 32 + 32 + 32 + kem::ML_KEM_CIPHERTEXT + frodo::CIPHERTEXT + 8 + 1 + 12;
pub const PURPOSE: &[u8] = b"setup";
const FLAG_PSK: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub setup_key_id: [u8; 32],
    /// Zero if the setup key's own X25519 and ML-KEM keys are used.
    pub receive_key_id: [u8; 32],
    pub ephemeral: [u8; kem::X25519_KEY],
    pub ml_kem_ct: Vec<u8>,
    pub frodo_ct: Vec<u8>,
    pub created: u64,
    pub flags: u8,
    pub nonce: [u8; 12],
}

impl Header {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.ml_kem_ct.len() != kem::ML_KEM_CIPHERTEXT || self.frodo_ct.len() != frodo::CIPHERTEXT || self.flags & !FLAG_PSK != 0 {
            return Err(Error::Input);
        }
        let mut out = Vec::with_capacity(HEADER);
        out.push(VERSION);
        out.extend_from_slice(&SUITE.to_be_bytes());
        out.extend_from_slice(&self.setup_key_id);
        out.extend_from_slice(&self.receive_key_id);
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.ml_kem_ct);
        out.extend_from_slice(&self.frodo_ct);
        out.extend_from_slice(&self.created.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&self.nonce);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.u8()? != VERSION || reader.u16()? != SUITE {
            return Err(Error::Input);
        }
        let header = Self {
            setup_key_id: reader.array()?,
            receive_key_id: reader.array()?,
            ephemeral: reader.array()?,
            ml_kem_ct: reader.bytes(kem::ML_KEM_CIPHERTEXT)?.to_vec(),
            frodo_ct: reader.bytes(frodo::CIPHERTEXT)?.to_vec(),
            created: reader.u64()?,
            flags: reader.u8()?,
            nonce: reader.array()?,
        };
        reader.finish()?;
        if header.flags & !FLAG_PSK != 0 {
            return Err(Error::Input);
        }
        Ok(header)
    }
}

/// What the sender states about itself and about both device lists as it sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub sender_account_id: Vec<u8>,
    pub sender_device_id: [u8; DEVICE_ID],
    pub sender_era: u32,
    pub sender_seq: u32,
    pub sender_head: [u8; 32],
    pub recipient_era: u32,
    pub recipient_seq: u32,
    pub recipient_head: [u8; 32],
}

impl Claims {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !(ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.sender_account_id.len()) {
            return Err(Error::Input);
        }
        let mut out = vec(&self.sender_account_id);
        out.extend_from_slice(&self.sender_device_id);
        out.extend_from_slice(&self.sender_era.to_be_bytes());
        out.extend_from_slice(&self.sender_seq.to_be_bytes());
        out.extend_from_slice(&self.sender_head);
        out.extend_from_slice(&self.recipient_era.to_be_bytes());
        out.extend_from_slice(&self.recipient_seq.to_be_bytes());
        out.extend_from_slice(&self.recipient_head);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let claims = Self {
            sender_account_id: reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec(),
            sender_device_id: reader.array()?,
            sender_era: reader.u32()?,
            sender_seq: reader.u32()?,
            sender_head: reader.array()?,
            recipient_era: reader.u32()?,
            recipient_seq: reader.u32()?,
            recipient_head: reader.array()?,
        };
        reader.finish()?;
        Ok(claims)
    }
}

/// The device a setup is for.
pub struct Device<'a> {
    pub account_id: &'a [u8],
    pub device_id: &'a [u8; DEVICE_ID],
    pub identity_key_id: &'a [u8; 32],
}

/// Random bytes a setup consumes. Each field is used once.
pub struct Randomness {
    pub ephemeral: Zeroizing<[u8; kem::X25519_KEY]>,
    pub ml_kem: Zeroizing<[u8; 32]>,
    pub frodo: Zeroizing<[u8; frodo::ENCAPSULATION_RANDOMNESS]>,
    pub nonce: [u8; 12],
    pub signature: Zeroizing<[u8; 32]>,
}

pub struct Sent {
    pub header: Vec<u8>,
    pub sealed: Vec<u8>,
    pub transcript: [u8; 64],
    pub sid: [u8; 16],
    pub root: Zeroizing<[u8; 32]>,
}

fn key_usable(owner: &Owner, device: &Device, time: u64) -> bool {
    owner.belongs_to(device.account_id, device.device_id) && owner.valid_at(time)
}

/// Creates a setup for `recipient`. The published keys must already have been accepted
/// (section 5.4). `psk` is empty unless a pre-shared key is mixed in.
#[allow(clippy::too_many_arguments)]
pub fn send(
    identity: &signature::PrivateKey,
    identity_public_key: &[u8],
    claims: &Claims,
    recipient: &Device,
    setup_key: &SetupKey,
    receive_key: Option<&ReceiveKey>,
    created: u64,
    psk: &[u8],
    randomness: &Randomness,
) -> Result<Sent> {
    if !key_usable(&setup_key.owner, recipient, created) || receive_key.is_some_and(|key| !key_usable(&key.owner, recipient, created)) {
        return Err(Error::Input);
    }
    let (x25519, ml_kem, receive_key_id) = match receive_key {
        Some(key) => (&key.x25519, &key.ml_kem, key.id()?),
        None => (&setup_key.x25519, &setup_key.ml_kem, [0u8; 32]),
    };
    let ss_x = kem::x25519(&randomness.ephemeral, x25519)?;
    let (ml_kem_ct, ss_m) = kem::ml_kem_encapsulate(ml_kem, &randomness.ml_kem)?;
    let (frodo_ct, ss_f) = frodo::encapsulate(&setup_key.frodo, &randomness.frodo)?;

    let header = Header {
        setup_key_id: setup_key.id()?,
        receive_key_id,
        ephemeral: kem::x25519_public_key(&randomness.ephemeral)?,
        ml_kem_ct,
        frodo_ct,
        created,
        flags: if psk.is_empty() { 0 } else { FLAG_PSK },
        nonce: randomness.nonce,
    }
    .encode()?;
    let claims = claims.encode()?;
    let transcript = setup_transcript(&header, recipient.account_id, recipient.device_id, recipient.identity_key_id);
    let keys = setup_keys(&transcript, &ss_x[..], &ss_m[..], &ss_f[..], &claims, psk);

    let signed = signature::sign(identity, identity_public_key, PURPOSE, &frame(&[&transcript, &claims]), &randomness.signature)?;
    let mut plaintext = claims;
    plaintext.extend_from_slice(&signed);
    let sealed = seal(&keys.seal_key[..], &randomness.nonce, &transcript, &plaintext)?;
    Ok(Sent { header, sealed, transcript, sid: keys.sid, root: keys.root })
}

/// The receiver's own keys for the setup at hand.
pub struct Own<'a> {
    pub device: Device<'a>,
    pub setup_key: &'a SetupKey,
    pub setup_private_key: &'a SetupPrivateKey,
    /// The receive key named by the header, if it names one.
    pub receive_key: Option<(&'a ReceiveKey, &'a ReceivePrivateKey)>,
}

/// A setup that decrypted correctly. Nothing about it is authentic yet.
pub struct Opened {
    pub transcript: [u8; 64],
    pub sid: [u8; 16],
    pub claims: Claims,
    encoded_claims: Vec<u8>,
    signed: Vec<u8>,
    root: Zeroizing<[u8; 32]>,
}

pub struct Accepted {
    pub transcript: [u8; 64],
    pub sid: [u8; 16],
    pub claims: Claims,
    pub root: Zeroizing<[u8; 32]>,
}

/// Steps 1 to 4 of section 7.3. `now` is the receiver's clock.
pub fn receive(header: &[u8], sealed: &[u8], own: &Own, now: u64, psk: &[u8]) -> Result<Opened> {
    let decoded = Header::decode(header)?;
    if (decoded.flags & FLAG_PSK != 0) == psk.is_empty() || decoded.created > now.saturating_add(CLOCK_TOLERANCE) {
        return Err(Error::Input);
    }
    if !equal(&decoded.setup_key_id, &own.setup_key.id()?) || !key_usable(&own.setup_key.owner, &own.device, decoded.created) {
        return Err(Error::Input);
    }
    let names_receive_key = decoded.receive_key_id != [0u8; 32];
    let (ss_x, ss_m) = match own.receive_key {
        Some((key, private)) if names_receive_key => {
            if !equal(&decoded.receive_key_id, &key.id()?) || !key_usable(&key.owner, &own.device, decoded.created) {
                return Err(Error::Input);
            }
            if !equal(&kem::x25519_public_key(&private.x25519)?, &key.x25519) {
                return Err(Error::KeyMismatch);
            }
            (kem::x25519(&private.x25519, &decoded.ephemeral)?, kem::ml_kem_decapsulate(&private.ml_kem, &key.ml_kem, &decoded.ml_kem_ct)?)
        }
        None if !names_receive_key => {
            let private = own.setup_private_key;
            if !equal(&kem::x25519_public_key(&private.x25519)?, &own.setup_key.x25519) {
                return Err(Error::KeyMismatch);
            }
            (kem::x25519(&private.x25519, &decoded.ephemeral)?, kem::ml_kem_decapsulate(&private.ml_kem, &own.setup_key.ml_kem, &decoded.ml_kem_ct)?)
        }
        _ => return Err(Error::Input),
    };
    let (frodo_public_key, frodo_private_key) = frodo::keypair(&own.setup_private_key.frodo)?;
    if !equal(&frodo_public_key, &own.setup_key.frodo) {
        return Err(Error::KeyMismatch);
    }
    let ss_f = frodo::decapsulate(&frodo_private_key, &decoded.frodo_ct)?;

    let transcript = setup_transcript(header, own.device.account_id, own.device.device_id, own.device.identity_key_id);
    // The root depends on the claims, which are inside the sealed part: open it with the seal
    // key first, then derive again with the claims.
    let seal_key = setup_keys(&transcript, &ss_x[..], &ss_m[..], &ss_f[..], &[], psk).seal_key;
    let plaintext = open(&seal_key[..], &decoded.nonce, &transcript, sealed)?;
    let split = plaintext.len().checked_sub(signature::SIGNATURE).ok_or(Error::Rejected)?;
    let (encoded_claims, signed) = plaintext.split_at(split);
    let claims = Claims::decode(encoded_claims).map_err(|_| Error::Rejected)?;
    let keys = setup_keys(&transcript, &ss_x[..], &ss_m[..], &ss_f[..], encoded_claims, psk);
    Ok(Opened { transcript, sid: keys.sid, claims, encoded_claims: encoded_claims.to_vec(), signed: signed.to_vec(), root: keys.root })
}

impl Opened {
    /// Step 5 of section 7.3: `identity_public_key` is the identity key of the device the
    /// claims name, taken from the sender's device list.
    pub fn verify(self, identity_public_key: &[u8]) -> Result<Accepted> {
        if !signature::verify(identity_public_key, PURPOSE, &frame(&[&self.transcript, &self.encoded_claims]), &self.signed) {
            return Err(Error::Rejected);
        }
        Ok(Accepted { transcript: self.transcript, sid: self.sid, claims: self.claims, root: self.root })
    }
}
