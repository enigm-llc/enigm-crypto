//! Published device keys (section 5): receive keys and setup keys.

use zeroize::Zeroizing;

use crate::encoding::{frame, hash32, label, vec, Reader};
use crate::{kem, signature, Error, Result, SUITE};

/// Sizes of FrodoKEM-1344, repeated here so that keys can be decoded without its code.
pub const FRODO_PUBLIC_KEY: usize = 21520;
pub const FRODO_KEYGEN_RANDOMNESS: usize = 112;

pub const ACCOUNT_ID_MIN: usize = 16;
pub const ACCOUNT_ID_MAX: usize = 64;
pub const DEVICE_ID: usize = 16;

const DAY: u64 = 24 * 60 * 60 * 1000;
pub const RECEIVE_KEY_LIFETIME: u64 = 14 * DAY;
pub const SETUP_KEY_LIFETIME: u64 = 90 * DAY;
pub const CLOCK_TOLERANCE: u64 = 5 * 60 * 1000;

pub const RECEIVE_KEY_PURPOSE: &[u8] = b"receive key";
pub const SETUP_KEY_PURPOSE: &[u8] = b"setup key";

/// Fields that receive keys and setup keys share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub account_id: Vec<u8>,
    pub device_id: [u8; DEVICE_ID],
    pub serial: u32,
    pub not_before: u64,
    pub not_after: u64,
}

impl Owner {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&SUITE.to_be_bytes());
        out.extend_from_slice(&vec(&self.account_id));
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
    }

    fn check(&self, lifetime: u64) -> Result<()> {
        let id_ok = (ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.account_id.len());
        let span = self.not_after.checked_sub(self.not_before).ok_or(Error::Input)?;
        if id_ok && span > 0 && span <= lifetime {
            Ok(())
        } else {
            Err(Error::Input)
        }
    }

    fn decode(reader: &mut Reader, lifetime: u64) -> Result<Self> {
        if reader.u16()? != SUITE {
            return Err(Error::Input);
        }
        let owner = Self {
            account_id: reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec(),
            device_id: reader.array()?,
            serial: reader.u32()?,
            not_before: reader.u64()?,
            not_after: reader.u64()?,
        };
        owner.check(lifetime)?;
        Ok(owner)
    }

    /// Whether `time` lies inside the validity, with the clock tolerance.
    pub fn valid_at(&self, time: u64) -> bool {
        time.saturating_add(CLOCK_TOLERANCE) >= self.not_before && time <= self.not_after.saturating_add(CLOCK_TOLERANCE)
    }

    pub fn belongs_to(&self, account_id: &[u8], device_id: &[u8; DEVICE_ID]) -> bool {
        self.account_id == account_id && &self.device_id == device_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveKey {
    pub owner: Owner,
    pub x25519: [u8; kem::X25519_KEY],
    pub ml_kem: Vec<u8>,
}

impl ReceiveKey {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.owner.check(RECEIVE_KEY_LIFETIME)?;
        if self.ml_kem.len() != kem::ML_KEM_PUBLIC_KEY {
            return Err(Error::Input);
        }
        let mut out = Vec::with_capacity(1700);
        self.owner.encode(&mut out);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.ml_kem);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let key = Self {
            owner: Owner::decode(&mut reader, RECEIVE_KEY_LIFETIME)?,
            x25519: reader.array()?,
            ml_kem: reader.bytes(kem::ML_KEM_PUBLIC_KEY)?.to_vec(),
        };
        reader.finish()?;
        Ok(key)
    }

    pub fn id(&self) -> Result<[u8; 32]> {
        Ok(hash32(&frame(&[&label("receive key"), &self.encode()?])))
    }

    pub fn sign(&self, identity: &signature::PrivateKey, identity_public_key: &[u8], randomness: &[u8; 32]) -> Result<Vec<u8>> {
        signature::sign(identity, identity_public_key, RECEIVE_KEY_PURPOSE, &self.encode()?, randomness)
    }

    pub fn verify(&self, identity_public_key: &[u8], signed: &[u8]) -> bool {
        self.encode().is_ok_and(|encoded| signature::verify(identity_public_key, RECEIVE_KEY_PURPOSE, &encoded, signed))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupKey {
    pub owner: Owner,
    pub x25519: [u8; kem::X25519_KEY],
    pub ml_kem: Vec<u8>,
    pub frodo: Vec<u8>,
}

impl SetupKey {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.owner.check(SETUP_KEY_LIFETIME)?;
        if self.ml_kem.len() != kem::ML_KEM_PUBLIC_KEY || self.frodo.len() != FRODO_PUBLIC_KEY {
            return Err(Error::Input);
        }
        let mut out = Vec::with_capacity(23300);
        self.owner.encode(&mut out);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.ml_kem);
        out.extend_from_slice(&self.frodo);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let key = Self {
            owner: Owner::decode(&mut reader, SETUP_KEY_LIFETIME)?,
            x25519: reader.array()?,
            ml_kem: reader.bytes(kem::ML_KEM_PUBLIC_KEY)?.to_vec(),
            frodo: reader.bytes(FRODO_PUBLIC_KEY)?.to_vec(),
        };
        reader.finish()?;
        Ok(key)
    }

    pub fn id(&self) -> Result<[u8; 32]> {
        Ok(hash32(&frame(&[&label("setup key"), &self.encode()?])))
    }

    pub fn sign(&self, identity: &signature::PrivateKey, identity_public_key: &[u8], randomness: &[u8; 32]) -> Result<Vec<u8>> {
        signature::sign(identity, identity_public_key, SETUP_KEY_PURPOSE, &self.encode()?, randomness)
    }

    pub fn verify(&self, identity_public_key: &[u8], signed: &[u8]) -> bool {
        self.encode().is_ok_and(|encoded| signature::verify(identity_public_key, SETUP_KEY_PURPOSE, &encoded, signed))
    }
}

/// Private part of a receive key.
pub struct ReceivePrivateKey {
    pub x25519: Zeroizing<[u8; kem::X25519_KEY]>,
    pub ml_kem: Zeroizing<[u8; kem::ML_KEM_SEED]>,
}

impl ReceivePrivateKey {
    pub fn public(&self, owner: Owner) -> Result<ReceiveKey> {
        Ok(ReceiveKey { owner, x25519: kem::x25519_public_key(&self.x25519)?, ml_kem: kem::ml_kem_public_key(&self.ml_kem) })
    }
}

/// Private part of a setup key. The FrodoKEM key is kept as the randomness it is generated
/// from, like the others.
pub struct SetupPrivateKey {
    pub x25519: Zeroizing<[u8; kem::X25519_KEY]>,
    pub ml_kem: Zeroizing<[u8; kem::ML_KEM_SEED]>,
    pub frodo: Zeroizing<[u8; FRODO_KEYGEN_RANDOMNESS]>,
}

#[cfg(feature = "messaging")]
impl SetupPrivateKey {
    pub fn public(&self, owner: Owner) -> Result<SetupKey> {
        let (frodo, _) = crate::frodo::keypair(&self.frodo)?;
        Ok(SetupKey { owner, x25519: kem::x25519_public_key(&self.x25519)?, ml_kem: kem::ml_kem_public_key(&self.ml_kem), frodo })
    }
}
