//! Device lists (section 6): the chain of signed entries that says which devices belong to
//! an account.

use crate::encoding::{frame, hash, label, vec, Reader};
use crate::keys::{ACCOUNT_ID_MAX, ACCOUNT_ID_MIN, DEVICE_ID};
use crate::signature;
use crate::{Error, Result};

pub const DEVICES_PER_ACCOUNT: usize = 5;
pub const PURPOSE: &[u8] = b"device list entry";
const VERSION: u8 = 1;
const SUITES_MAX: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Add { identity: Vec<u8>, suites: Vec<u16> },
    Remove,
    Update { suites: Vec<u16> },
    /// A device of this era denies having started the next one.
    Reject { genesis: [u8; 64] },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub account_id: Vec<u8>,
    pub era: u32,
    pub seq: u32,
    /// Entry hash of `seq - 1`, zero for the first entry.
    pub previous: [u8; 64],
    /// Last entry hash of the previous era, zero unless this entry starts a later era.
    pub previous_era_head: [u8; 64],
    /// The device the entry is about.
    pub device_id: [u8; DEVICE_ID],
    /// The device that signs the entry.
    pub signer: [u8; DEVICE_ID],
    pub time: u64,
    pub action: Action,
}

fn check_suites(suites: &[u16]) -> Result<()> {
    // Strictly increasing, so that a set of suites has one encoding.
    if suites.is_empty() || suites.len() > SUITES_MAX || suites.windows(2).any(|pair| pair[0] >= pair[1]) {
        Err(Error::Input)
    } else {
        Ok(())
    }
}

fn write_suites(out: &mut Vec<u8>, suites: &[u16]) -> Result<()> {
    check_suites(suites)?;
    out.push(suites.len() as u8);
    for suite in suites {
        out.extend_from_slice(&suite.to_be_bytes());
    }
    Ok(())
}

fn read_suites(reader: &mut Reader) -> Result<Vec<u16>> {
    let count = reader.u8()? as usize;
    let suites = (0..count).map(|_| reader.u16()).collect::<Result<Vec<_>>>()?;
    check_suites(&suites)?;
    Ok(suites)
}

impl Entry {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !(ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.account_id.len()) {
            return Err(Error::Input);
        }
        let mut out = vec![VERSION];
        out.extend_from_slice(&vec(&self.account_id));
        out.extend_from_slice(&self.era.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.previous);
        out.extend_from_slice(&self.previous_era_head);
        out.push(match self.action {
            Action::Add { .. } => 1,
            Action::Remove => 2,
            Action::Update { .. } => 3,
            Action::Reject { .. } => 4,
        });
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&self.signer);
        out.extend_from_slice(&self.time.to_be_bytes());
        match &self.action {
            Action::Add { identity, suites } => {
                if identity.len() != signature::PUBLIC_KEY {
                    return Err(Error::Input);
                }
                out.extend_from_slice(identity);
                write_suites(&mut out, suites)?;
            }
            Action::Update { suites } => write_suites(&mut out, suites)?,
            Action::Remove => {}
            Action::Reject { genesis } => out.extend_from_slice(genesis),
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.u8()? != VERSION {
            return Err(Error::Input);
        }
        let account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
        let era = reader.u32()?;
        let seq = reader.u32()?;
        let previous = reader.array()?;
        let previous_era_head = reader.array()?;
        let action = reader.u8()?;
        let device_id = reader.array()?;
        let signer = reader.array()?;
        let time = reader.u64()?;
        let action = match action {
            1 => Action::Add { identity: reader.bytes(signature::PUBLIC_KEY)?.to_vec(), suites: read_suites(&mut reader)? },
            2 => Action::Remove,
            3 => Action::Update { suites: read_suites(&mut reader)? },
            4 => Action::Reject { genesis: reader.array()? },
            _ => return Err(Error::Input),
        };
        reader.finish()?;
        Ok(Self { account_id, era, seq, previous, previous_era_head, device_id, signer, time, action })
    }

    pub fn sign(&self, identity: &signature::PrivateKey, identity_public_key: &[u8], randomness: &[u8; 32]) -> Result<Vec<u8>> {
        signature::sign(identity, identity_public_key, PURPOSE, &self.encode()?, randomness)
    }
}

pub fn entry_hash(encoded: &[u8], signed: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("device list entry"), encoded, signed]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub device_id: [u8; DEVICE_ID],
    pub identity: Vec<u8>,
    pub suites: Vec<u16>,
    /// Sequence number of the entry that added the device.
    pub added_seq: u32,
}

/// One era of an account, as far as it has been verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceList {
    pub account_id: Vec<u8>,
    pub era: u32,
    /// Sequence number of the last entry applied.
    pub seq: u32,
    /// Entry hash of the last entry applied.
    pub head: [u8; 64],
    /// Entry hash of the first entry of the era.
    pub genesis: [u8; 64],
    pub active: Vec<Member>,
    /// Devices that were removed and cannot come back.
    pub removed: Vec<[u8; DEVICE_ID]>,
    /// First entries of a next era that a device of this era has rejected.
    pub rejected: Vec<[u8; 64]>,
    /// Entry hash at every sequence number, to answer what the list was at an earlier point.
    pub heads: Vec<[u8; 64]>,
    /// The time its first entry states: since when the account has these keys.
    pub started: u64,
}

impl DeviceList {
    /// Starts an era from its first entry. `previous` is the era before it as the caller
    /// holds it, or `None` for era 0.
    pub fn start(encoded: &[u8], signed: &[u8], previous: Option<&DeviceList>) -> Result<Self> {
        Self::begin(encoded, signed, previous, false)
    }

    /// Starts from the first entry of an era later than 0 for an account that has not been
    /// seen before. Nothing ties it to the era before it, so the caller must have a
    /// transparency proof for the resulting list before using it.
    pub fn start_first_seen(encoded: &[u8], signed: &[u8]) -> Result<Self> {
        Self::begin(encoded, signed, None, true)
    }

    fn begin(encoded: &[u8], signed: &[u8], previous: Option<&DeviceList>, first_seen: bool) -> Result<Self> {
        let entry = Entry::decode(encoded)?;
        let Action::Add { identity, suites } = &entry.action else {
            return Err(Error::Rejected);
        };
        let expected_previous_head = match previous {
            Some(list) if list.account_id == entry.account_id && list.era.checked_add(1) == Some(entry.era) => list.head,
            None if entry.era == 0 => [0u8; 64],
            None if first_seen => entry.previous_era_head,
            _ => return Err(Error::Rejected),
        };
        if entry.seq != 0 || entry.previous != [0u8; 64] || entry.previous_era_head != expected_previous_head || entry.signer != entry.device_id {
            return Err(Error::Rejected);
        }
        if !signature::verify(identity, PURPOSE, encoded, signed) {
            return Err(Error::Rejected);
        }
        let genesis = entry_hash(encoded, signed);
        if previous.is_some_and(|list| list.rejected.contains(&genesis)) {
            return Err(Error::Rejected);
        }
        Ok(Self {
            account_id: entry.account_id,
            era: entry.era,
            seq: 0,
            head: genesis,
            genesis,
            active: vec![Member { device_id: entry.device_id, identity: identity.clone(), suites: suites.clone(), added_seq: 0 }],
            removed: Vec::new(),
            rejected: Vec::new(),
            heads: vec![genesis],
            started: entry.time,
        })
    }

    pub fn member(&self, device_id: &[u8; DEVICE_ID]) -> Option<&Member> {
        self.active.iter().find(|member| &member.device_id == device_id)
    }

    /// Applies the next entry. The list is unchanged if the entry is not valid.
    pub fn apply(&mut self, encoded: &[u8], signed: &[u8]) -> Result<()> {
        let entry = Entry::decode(encoded)?;
        let continues = entry.account_id == self.account_id && entry.era == self.era && Some(entry.seq) == self.seq.checked_add(1) && entry.previous == self.head && entry.previous_era_head == [0u8; 64];
        if !continues {
            return Err(Error::Rejected);
        }
        let signer = self.member(&entry.signer).ok_or(Error::Rejected)?;
        if !signature::verify(&signer.identity, PURPOSE, encoded, signed) {
            return Err(Error::Rejected);
        }
        match &entry.action {
            Action::Add { identity, suites } => {
                let known = self.member(&entry.device_id).is_some() || self.removed.contains(&entry.device_id) || self.active.iter().any(|member| &member.identity == identity);
                if known || self.active.len() >= DEVICES_PER_ACCOUNT {
                    return Err(Error::Rejected);
                }
                self.active.push(Member { device_id: entry.device_id, identity: identity.clone(), suites: suites.clone(), added_seq: entry.seq });
            }
            Action::Update { suites } => {
                if entry.signer != entry.device_id {
                    return Err(Error::Rejected);
                }
                let position = self.active.iter().position(|member| member.device_id == entry.device_id).ok_or(Error::Rejected)?;
                self.active[position].suites = suites.clone();
            }
            Action::Remove => {
                let position = self.active.iter().position(|member| member.device_id == entry.device_id).ok_or(Error::Rejected)?;
                self.active.remove(position);
                self.removed.push(entry.device_id);
            }
            Action::Reject { genesis } => {
                if entry.signer != entry.device_id || self.rejected.contains(genesis) {
                    return Err(Error::Rejected);
                }
                self.rejected.push(*genesis);
            }
        }
        self.seq = entry.seq;
        self.head = entry_hash(encoded, signed);
        self.heads.push(self.head);
        Ok(())
    }
}

/// Sixty digits two users compare, from the first entry of each account's era
/// (section 6.5). The order of the arguments does not matter.
pub fn verification_code(first: &[u8; 64], second: &[u8; 64]) -> String {
    let (low, high) = if first <= second { (first, second) } else { (second, first) };
    let digest = hash(&frame(&[&label("verification code"), low, high]));
    digest
        .chunks(5)
        .take(12)
        .map(|group| {
            let value = group.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
            format!("{:05}", value % 100_000)
        })
        .collect()
}

impl DeviceList {
    /// Section 5.4 for a receive key: signed by an active device of this account, naming
    /// that account and device, valid now, and not older than the newest one accepted.
    pub fn accept_receive_key(&self, encoded: &[u8], signed: &[u8], now: u64, highest_serial: u32) -> Result<crate::keys::ReceiveKey> {
        let key = crate::keys::ReceiveKey::decode(encoded)?;
        let member = self.publisher(&key.owner, now, highest_serial)?;
        if !signature::verify(&member.identity, crate::keys::RECEIVE_KEY_PURPOSE, encoded, signed) {
            return Err(Error::Rejected);
        }
        Ok(key)
    }

    /// Section 5.4 for a setup key.
    pub fn accept_setup_key(&self, encoded: &[u8], signed: &[u8], now: u64, highest_serial: u32) -> Result<crate::keys::SetupKey> {
        let key = crate::keys::SetupKey::decode(encoded)?;
        let member = self.publisher(&key.owner, now, highest_serial)?;
        if !signature::verify(&member.identity, crate::keys::SETUP_KEY_PURPOSE, encoded, signed) {
            return Err(Error::Rejected);
        }
        Ok(key)
    }

    fn publisher(&self, owner: &crate::keys::Owner, now: u64, highest_serial: u32) -> Result<&Member> {
        if owner.account_id != self.account_id || !owner.valid_at(now) || owner.serial < highest_serial {
            return Err(Error::Rejected);
        }
        self.member(&owner.device_id).ok_or(Error::Rejected)
    }
}


impl DeviceList {
    /// The record kept in the store. It is read back without checking signatures again.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend_from_slice(&vec(&self.account_id));
        out.extend_from_slice(&self.era.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.genesis);
        out.extend_from_slice(&self.started.to_be_bytes());
        out.push(self.active.len() as u8);
        for member in &self.active {
            out.extend_from_slice(&member.device_id);
            out.extend_from_slice(&member.identity);
            out.push(member.suites.len() as u8);
            for suite in &member.suites {
                out.extend_from_slice(&suite.to_be_bytes());
            }
            out.extend_from_slice(&member.added_seq.to_be_bytes());
        }
        let lists: [Vec<&[u8]>; 3] = [self.removed.iter().map(|id| &id[..]).collect(), self.rejected.iter().map(|hash| &hash[..]).collect(), self.heads.iter().map(|hash| &hash[..]).collect()];
        for list in lists {
            out.extend_from_slice(&(list.len() as u32).to_be_bytes());
            for item in list {
                out.extend_from_slice(item);
            }
        }
        out
    }

    pub fn decode(record: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(record);
        if reader.u8()? != 1 {
            return Err(Error::Input);
        }
        let account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
        let era = reader.u32()?;
        let seq = reader.u32()?;
        let genesis = reader.array()?;
        let started = reader.u64()?;
        let mut active = Vec::new();
        for _ in 0..reader.u8()? {
            let device_id = reader.array()?;
            let identity = reader.bytes(signature::PUBLIC_KEY)?.to_vec();
            let count = reader.u8()? as usize;
            let suites = (0..count).map(|_| reader.u16()).collect::<Result<Vec<_>>>()?;
            active.push(Member { device_id, identity, suites, added_seq: reader.u32()? });
        }
        let mut removed = Vec::new();
        for _ in 0..reader.u32()? {
            removed.push(reader.array()?);
        }
        let mut rejected = Vec::new();
        for _ in 0..reader.u32()? {
            rejected.push(reader.array()?);
        }
        let mut heads: Vec<[u8; 64]> = Vec::new();
        for _ in 0..reader.u32()? {
            heads.push(reader.array()?);
        }
        reader.finish()?;
        let head = *heads.last().ok_or(Error::Input)?;
        if heads.len() != seq as usize + 1 || heads[0] != genesis || active.len() > DEVICES_PER_ACCOUNT {
            return Err(Error::Input);
        }
        Ok(Self { account_id, era, seq, head, genesis, active, removed, rejected, heads, started })
    }
}
