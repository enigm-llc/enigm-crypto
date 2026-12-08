//! Packets (section 7.6): the encoding, without any key.

use crate::encoding::{vec, Reader};
use crate::{frodo, kem, setup, Error, Result};

pub const VERSION: u8 = 1;
pub const FLAG_SETUP: u8 = 1;
pub const FLAG_STEP: u8 = 2;
pub const FLAG_STATE: u8 = 4;
pub const FLAG_DETACHED: u8 = 8;

pub const PAYLOAD_NONE: u8 = 0;
pub const PAYLOAD_CONTENT_KEY: u8 = 1;
pub const PAYLOAD_HISTORY_KEY: u8 = 2;
pub const PAYLOAD_CONTROL: u8 = 3;

pub const STEP_STANDARD: u8 = 1;
pub const STEP_DEEP: u8 = 2;

const TAG: usize = 16;
const SEALED_MAX: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub receive_key_id: [u8; 32],
    pub ephemeral: [u8; kem::X25519_KEY],
    pub ml_kem_ct: Vec<u8>,
    /// Setup key identifier and FrodoKEM ciphertext of a deep step.
    pub deep: Option<([u8; 32], Vec<u8>)>,
}

impl Step {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.ml_kem_ct.len() != kem::ML_KEM_CIPHERTEXT || self.deep.as_ref().is_some_and(|(_, ct)| ct.len() != frodo::CIPHERTEXT) {
            return Err(Error::Input);
        }
        let mut out = Vec::with_capacity(1700);
        out.push(if self.deep.is_some() { STEP_DEEP } else { STEP_STANDARD });
        out.extend_from_slice(&self.receive_key_id);
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.ml_kem_ct);
        if let Some((setup_key_id, frodo_ct)) = &self.deep {
            out.extend_from_slice(setup_key_id);
            out.extend_from_slice(frodo_ct);
        }
        Ok(out)
    }

    fn read(reader: &mut Reader) -> Result<Self> {
        let kind = reader.u8()?;
        if kind != STEP_STANDARD && kind != STEP_DEEP {
            return Err(Error::Input);
        }
        Ok(Self {
            receive_key_id: reader.array()?,
            ephemeral: reader.array()?,
            ml_kem_ct: reader.bytes(kem::ML_KEM_CIPHERTEXT)?.to_vec(),
            deep: if kind == STEP_DEEP { Some((reader.array()?, reader.bytes(frodo::CIPHERTEXT)?.to_vec())) } else { None },
        })
    }
}

/// The sender's view of both device lists and of its own receive key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub sender_era: u32,
    pub sender_seq: u32,
    pub sender_head: [u8; 16],
    pub recipient_era: u32,
    pub recipient_seq: u32,
    pub recipient_head: [u8; 16],
    pub sender_receive_key: [u8; 8],
}

impl State {
    pub const LENGTH: usize = 56;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LENGTH);
        out.extend_from_slice(&self.sender_era.to_be_bytes());
        out.extend_from_slice(&self.sender_seq.to_be_bytes());
        out.extend_from_slice(&self.sender_head);
        out.extend_from_slice(&self.recipient_era.to_be_bytes());
        out.extend_from_slice(&self.recipient_seq.to_be_bytes());
        out.extend_from_slice(&self.recipient_head);
        out.extend_from_slice(&self.sender_receive_key);
        out
    }

    fn read(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            sender_era: reader.u32()?,
            sender_seq: reader.u32()?,
            sender_head: reader.array()?,
            recipient_era: reader.u32()?,
            recipient_seq: reader.u32()?,
            recipient_head: reader.array()?,
            sender_receive_key: reader.array()?,
        })
    }
}

/// Everything of a packet that comes before the nonce.
pub struct Sections<'a> {
    pub sid: &'a [u8; 16],
    pub epoch: u32,
    pub n: u32,
    /// Encoded setup header and the sealed part.
    pub setup: Option<(&'a [u8], &'a [u8])>,
    /// Number of packets of the previous epoch, and the encoded step.
    pub step: Option<(u32, &'a [u8])>,
    pub state: Option<&'a State>,
    pub detached: bool,
}

impl Sections<'_> {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.setup.is_some() && (self.epoch != 0 || self.step.is_some()) {
            return Err(Error::Input);
        }
        let mut flags = VERSION << 4;
        flags |= if self.setup.is_some() { FLAG_SETUP } else { 0 };
        flags |= if self.step.is_some() { FLAG_STEP } else { 0 };
        flags |= if self.state.is_some() { FLAG_STATE } else { 0 };
        flags |= if self.detached { FLAG_DETACHED } else { 0 };
        let mut out = vec![flags];
        out.extend_from_slice(&self.sid[..8]);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes());
        if let Some((header, sealed)) = self.setup {
            if header.len() != setup::HEADER || sealed.len() > SEALED_MAX {
                return Err(Error::Input);
            }
            out.extend_from_slice(header);
            out.extend_from_slice(&vec(sealed));
        }
        if let Some((pn, step)) = self.step {
            out.extend_from_slice(&pn.to_be_bytes());
            out.extend_from_slice(step);
        }
        if let Some(state) = self.state {
            out.extend_from_slice(&state.encode());
        }
        Ok(out)
    }
}

/// A decoded packet. Nothing in it is authentic until the body has been opened.
#[derive(Debug)]
pub struct Packet<'a> {
    pub sid: [u8; 8],
    pub epoch: u32,
    pub n: u32,
    pub setup: Option<(&'a [u8], &'a [u8])>,
    pub step: Option<(u32, Step)>,
    /// The step as it was encoded, for the transcript.
    pub step_bytes: &'a [u8],
    pub state: Option<State>,
    pub detached: bool,
    /// Every byte before the nonce.
    pub header: &'a [u8],
    pub nonce: [u8; 12],
    pub body: &'a [u8],
}

impl<'a> Packet<'a> {
    pub fn decode(data: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let flags = reader.u8()?;
        if flags >> 4 != VERSION {
            return Err(Error::Input);
        }
        let sid = reader.array()?;
        let epoch = reader.u32()?;
        let n = reader.u32()?;
        let setup = if flags & FLAG_SETUP != 0 { Some((reader.bytes(setup::HEADER)?, reader.vec(TAG, SEALED_MAX)?)) } else { None };
        let (step, step_bytes) = if flags & FLAG_STEP != 0 {
            let pn = reader.u32()?;
            let before = reader.remaining();
            let step = Step::read(&mut reader)?;
            let start = data.len() - before;
            (Some((pn, step)), &data[start..start + before - reader.remaining()])
        } else {
            (None, &data[..0])
        };
        let state = if flags & FLAG_STATE != 0 { Some(State::read(&mut reader)?) } else { None };
        if setup.is_some() && (epoch != 0 || step.is_some()) || step.is_some() && epoch == 0 {
            return Err(Error::Input);
        }
        let header = &data[..data.len() - reader.remaining()];
        let nonce = reader.array()?;
        let body = reader.bytes(reader.remaining())?;
        if body.len() <= TAG {
            return Err(Error::Input);
        }
        Ok(Self { sid, epoch, n, setup, step, step_bytes, state, detached: flags & FLAG_DETACHED != 0, header, nonce, body })
    }
}
