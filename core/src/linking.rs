//! Adding a device (section 11.1) and the control payloads devices exchange.

use zeroize::Zeroizing;

use crate::encoding::{frame, hash, label, vec, Reader};
use crate::keys::{ACCOUNT_ID_MAX, ACCOUNT_ID_MIN, DEVICE_ID};
use crate::{Error, Result};

/// A link code is shown for at most this long.
pub const CODE_LIFETIME: u64 = 10 * 60 * 1000;
const VERSION: u8 = 1;

/// What the new device shows to be scanned. The secret never reaches the service.
pub struct LinkCode {
    pub account_id: Vec<u8>,
    pub device_id: [u8; DEVICE_ID],
    pub identity_key_id: [u8; 32],
    pub secret: Zeroizing<[u8; 32]>,
    pub expires: u64,
}

impl LinkCode {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !(ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.account_id.len()) {
            return Err(Error::Input);
        }
        let mut out = Zeroizing::new(vec![VERSION]);
        out.extend_from_slice(&vec(&self.account_id));
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&self.identity_key_id);
        out.extend_from_slice(&self.secret[..]);
        out.extend_from_slice(&self.expires.to_be_bytes());
        Ok(out)
    }

    /// Decodes a scanned code. A code that has expired, or that claims to live longer than
    /// a code may, is refused.
    pub fn decode(data: &[u8], now: u64) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.u8()? != VERSION {
            return Err(Error::Input);
        }
        let code = Self {
            account_id: reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec(),
            device_id: reader.array()?,
            identity_key_id: reader.array()?,
            secret: Zeroizing::new(reader.array()?),
            expires: reader.u64()?,
        };
        reader.finish()?;
        if code.expires < now || code.expires - now > CODE_LIFETIME {
            return Err(Error::Rejected);
        }
        Ok(code)
    }
}

/// The six digits both devices show, from the transcripts of the two setups.
pub fn digits(offer_transcript: &[u8; 64], accept_transcript: &[u8; 64]) -> u32 {
    let digest = hash(&frame(&[&label("link code"), offer_transcript, accept_transcript]));
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(first) % 1_000_000) as u32
}

/// Control payloads (payload type 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The receiver cannot use this session and asks for a new one.
    ReplaceSession { sid: [u8; 16] },
    /// An active device offers to add the device that showed a link code.
    LinkOffer,
    /// The new device accepts, naming the transcript of the offer's setup.
    LinkAccept { offer_transcript: [u8; 64] },
    /// Which contacts the user has verified, from one device of the account to another.
    Verified(Vec<Mark>),
}

/// A contact the user verified, or stopped trusting: the account and how its device list
/// began when it was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub account_id: Vec<u8>,
    pub era: u32,
    pub origin: [u8; 64],
    pub verified: bool,
}

/// Marks one after another, as they travel and as an application may keep them elsewhere.
pub fn encode_marks(marks: &[Mark]) -> Vec<u8> {
    let mut out = Vec::new();
    for mark in marks {
        out.extend_from_slice(&vec(&mark.account_id));
        out.extend_from_slice(&mark.era.to_be_bytes());
        out.extend_from_slice(&mark.origin);
        out.push(u8::from(mark.verified));
    }
    out
}

pub fn decode_marks(data: &[u8]) -> Result<Vec<Mark>> {
    let mut reader = Reader::new(data);
    let mut marks = Vec::new();
    while reader.remaining() > 0 {
        let account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
        let (era, origin) = (reader.u32()?, reader.array()?);
        let verified = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Input),
        };
        marks.push(Mark { account_id, era, origin, verified });
    }
    Ok(marks)
}

impl Control {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Control::ReplaceSession { sid } => [&[1u8][..], sid].concat(),
            Control::LinkOffer => vec![2],
            Control::LinkAccept { offer_transcript } => [&[3u8][..], offer_transcript].concat(),
            Control::Verified(marks) => [&[4u8][..], &encode_marks(marks)].concat(),
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let control = match reader.u8()? {
            1 => Control::ReplaceSession { sid: reader.array()? },
            2 => Control::LinkOffer,
            3 => Control::LinkAccept { offer_transcript: reader.array()? },
            4 => return Ok(Control::Verified(decode_marks(reader.bytes(reader.remaining())?)?)),
            _ => return Err(Error::Input),
        };
        reader.finish()?;
        Ok(control)
    }
}
