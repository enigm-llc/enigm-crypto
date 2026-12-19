//! Membership of a conversation (section 8.7): the chain of signed entries that says which
//! accounts belong to a conversation and which of them administer it.
//!
//! The chain is checked here against what the caller knows about the signers' device lists,
//! through [`Signers`]. Nothing in this module needs a device or a store.

use crate::encoding::{frame, hash, label, vec, Reader};
use crate::keys::{ACCOUNT_ID_MAX, ACCOUNT_ID_MIN, CLOCK_TOLERANCE, DEVICE_ID};
use crate::signature;
use crate::{Error, Result};

pub const PURPOSE: &[u8] = b"membership entry";
pub const MEMBERS_MAX: usize = 100;
pub const CHANGES_MAX: usize = 100;
pub const CONVERSATION_ID_MIN: usize = 16;
pub const CONVERSATION_ID_MAX: usize = 64;
/// Bytes of an entry hash that members show each other and that an entry names of its
/// signer's device list.
pub const SHORT_HEAD: usize = 16;
const VERSION: u8 = 1;
const RECORD_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Member,
    Administrator,
}

impl Role {
    fn byte(self) -> u8 {
        match self {
            Role::Member => 0,
            Role::Administrator => 1,
        }
    }

    pub fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Role::Member),
            1 => Ok(Role::Administrator),
            _ => Err(Error::Input),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Add { account_id: Vec<u8>, role: Role },
    Remove { account_id: Vec<u8> },
    Role { account_id: Vec<u8>, role: Role },
}

impl Change {
    pub fn account_id(&self) -> &[u8] {
        match self {
            Change::Add { account_id, .. } | Change::Remove { account_id } | Change::Role { account_id, .. } => account_id,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let (action, role) = match self {
            Change::Add { role, .. } => (1u8, role.byte()),
            Change::Remove { .. } => (2, 0),
            Change::Role { role, .. } => (3, role.byte()),
        };
        if !(ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.account_id().len()) {
            return Err(Error::Input);
        }
        let mut out = vec![action];
        out.extend_from_slice(&vec(self.account_id()));
        out.push(role);
        Ok(out)
    }

    fn read(reader: &mut Reader) -> Result<Self> {
        let action = reader.u8()?;
        let account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
        let role = reader.u8()?;
        match action {
            1 => Ok(Change::Add { account_id, role: Role::from_byte(role)? }),
            2 if role == 0 => Ok(Change::Remove { account_id }),
            3 => Ok(Change::Role { account_id, role: Role::from_byte(role)? }),
            _ => Err(Error::Input),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub suite: u16,
    pub conversation_id: Vec<u8>,
    pub seq: u32,
    /// Entry hash of `seq - 1`, zero for the first entry.
    pub previous: [u8; 64],
    pub signer_account_id: Vec<u8>,
    pub signer_device_id: [u8; DEVICE_ID],
    /// The signer's own device list as the signing device held it.
    pub signer_era: u32,
    pub signer_seq: u32,
    pub signer_head: [u8; SHORT_HEAD],
    pub time: u64,
    pub changes: Vec<Change>,
}

impl Entry {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !(CONVERSATION_ID_MIN..=CONVERSATION_ID_MAX).contains(&self.conversation_id.len())
            || !(ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.signer_account_id.len())
            || self.changes.is_empty()
            || self.changes.len() > CHANGES_MAX
        {
            return Err(Error::Input);
        }
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.suite.to_be_bytes());
        out.extend_from_slice(&vec(&self.conversation_id));
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.previous);
        out.extend_from_slice(&vec(&self.signer_account_id));
        out.extend_from_slice(&self.signer_device_id);
        out.extend_from_slice(&self.signer_era.to_be_bytes());
        out.extend_from_slice(&self.signer_seq.to_be_bytes());
        out.extend_from_slice(&self.signer_head);
        out.extend_from_slice(&self.time.to_be_bytes());
        out.push(self.changes.len() as u8);
        for change in &self.changes {
            out.extend_from_slice(&change.encode()?);
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.u8()? != VERSION {
            return Err(Error::Input);
        }
        let suite = reader.u16()?;
        let conversation_id = reader.vec(CONVERSATION_ID_MIN, CONVERSATION_ID_MAX)?.to_vec();
        let seq = reader.u32()?;
        let previous = reader.array()?;
        let signer_account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
        let signer_device_id = reader.array()?;
        let signer_era = reader.u32()?;
        let signer_seq = reader.u32()?;
        let signer_head = reader.array()?;
        let time = reader.u64()?;
        let count = reader.u8()? as usize;
        if count == 0 || count > CHANGES_MAX {
            return Err(Error::Input);
        }
        let changes = (0..count).map(|_| Change::read(&mut reader)).collect::<Result<Vec<_>>>()?;
        reader.finish()?;
        Ok(Self { suite, conversation_id, seq, previous, signer_account_id, signer_device_id, signer_era, signer_seq, signer_head, time, changes })
    }

    pub fn sign(&self, identity: &signature::PrivateKey, identity_public_key: &[u8], randomness: &[u8; 32]) -> Result<Vec<u8>> {
        signature::sign(identity, identity_public_key, PURPOSE, &self.encode()?, randomness)
    }
}

pub fn entry_hash(encoded: &[u8], signed: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("membership entry"), encoded, signed]))
}

/// What the verifying device knows about the device that signed an entry.
pub enum Signer {
    /// The device is active at the position the entry names: its identity key.
    Active(Vec<u8>),
    /// The device has left its account, or belongs to an earlier era of it.
    Retired,
    /// The verifying device must first fetch more of the signer account's device list.
    Fetch,
}

/// Looks up the signers of entries in the device lists the verifying device holds.
pub trait Signers {
    /// An error rejects the entry: the device is unknown at that position, or the entry names
    /// a list that differs from the one held.
    fn signer(&self, entry: &Entry) -> Result<Signer>;
}

/// A chain as a device holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub conversation_id: Vec<u8>,
    pub seq: u32,
    /// Time of the last entry.
    pub time: u64,
    /// Entry hash at every sequence number.
    pub heads: Vec<[u8; 64]>,
    pub members: Vec<(Vec<u8>, Role)>,
    /// Accounts that were members and are no longer.
    pub former: Vec<Vec<u8>>,
    /// A different entry was shown for a position held: nothing is sent to the conversation.
    pub forked: bool,
}

/// The result of accepting entries.
#[derive(Debug, PartialEq, Eq)]
pub enum Accepted {
    /// The entries are valid. The state after the last of them.
    Applied(Membership),
    /// These accounts' device lists must be fetched first. Nothing was applied.
    Fetch(Vec<Vec<u8>>),
    /// An entry differs from the one held at its position.
    Fork,
}

/// How a member's view compares with the chain held (section 8.7).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Observation {
    /// The same entry at that position, or an earlier one.
    Same,
    /// The member holds more: fetch the missing entries.
    Behind,
    /// A different entry at a position held.
    Fork,
}

impl Membership {
    pub fn head(&self) -> [u8; 64] {
        *self.heads.last().expect("a chain has an entry")
    }

    pub fn role(&self, account_id: &[u8]) -> Option<Role> {
        self.members.iter().find(|(member, _)| member == account_id).map(|(_, role)| *role)
    }

    pub fn is_member(&self, account_id: &[u8]) -> bool {
        self.role(account_id).is_some()
    }

    /// A member now, or one earlier.
    pub fn was_member(&self, account_id: &[u8]) -> bool {
        self.is_member(account_id) || self.former.iter().any(|former| former == account_id)
    }

    pub fn observe(&self, seq: u32, head: &[u8]) -> Result<Observation> {
        if head.len() != SHORT_HEAD {
            return Err(Error::Input);
        }
        Ok(match self.heads.get(seq as usize) {
            Some(held) if held[..SHORT_HEAD] == *head => Observation::Same,
            Some(_) => Observation::Fork,
            None => Observation::Behind,
        })
    }

    /// The state after one entry, from the state before it (`None` before the first). Only
    /// the rules of section 8.7 are checked here, not the signature.
    pub fn apply(before: Option<&Membership>, entry: &Entry, entry_hash: [u8; 64]) -> Result<Membership> {
        let mut next = match before {
            None => {
                if entry.seq != 0 || entry.previous != [0u8; 64] {
                    return Err(Error::Rejected);
                }
                Membership { conversation_id: entry.conversation_id.clone(), seq: 0, time: entry.time, heads: Vec::new(), members: Vec::new(), former: Vec::new(), forked: false }
            }
            Some(held) => {
                let continues = entry.conversation_id == held.conversation_id && Some(entry.seq) == held.seq.checked_add(1) && entry.previous == held.head() && entry.time >= held.time;
                if !continues || held.forked {
                    return Err(Error::Rejected);
                }
                held.clone()
            }
        };
        if entry.seq == 0 {
            let founder = matches!(&entry.changes[0], Change::Add { account_id, role: Role::Administrator } if *account_id == entry.signer_account_id);
            if !founder || entry.changes.iter().any(|change| !matches!(change, Change::Add { .. })) {
                return Err(Error::Rejected);
            }
        } else {
            let administrator = next.role(&entry.signer_account_id) == Some(Role::Administrator);
            let leaving = matches!(entry.changes.as_slice(), [Change::Remove { account_id }] if *account_id == entry.signer_account_id);
            if !administrator && !leaving {
                return Err(Error::Rejected);
            }
        }
        for change in &entry.changes {
            match change {
                Change::Add { account_id, role } => {
                    if next.is_member(account_id) || next.members.len() >= MEMBERS_MAX {
                        return Err(Error::Rejected);
                    }
                    next.members.push((account_id.clone(), *role));
                }
                Change::Remove { account_id } => {
                    let position = next.members.iter().position(|(member, _)| member == account_id).ok_or(Error::Rejected)?;
                    next.members.remove(position);
                    if !next.former.contains(account_id) {
                        next.former.push(account_id.clone());
                    }
                }
                Change::Role { account_id, role } => {
                    let member = next.members.iter_mut().find(|(member, _)| member == account_id).ok_or(Error::Rejected)?;
                    if member.1 == *role {
                        return Err(Error::Rejected);
                    }
                    member.1 = *role;
                }
            }
        }
        if !next.members.is_empty() && !next.members.iter().any(|(_, role)| *role == Role::Administrator) {
            return Err(Error::Rejected);
        }
        next.seq = entry.seq;
        next.time = entry.time;
        next.heads.push(entry_hash);
        Ok(next)
    }

    /// Accepts entries of a chain, in order, from the state held (`None` if none). Entries at
    /// positions already held are compared. A new entry signed by a device that has since left
    /// its account must be followed, in the same call, by an entry that verifies under an
    /// active device of an administrator; the last entry is always verified in full.
    ///
    /// Who may cover such entries is decided by the last state built from verified entries only
    /// (the state held, or the state after the last entry verified before them), never by the
    /// changes of the entries it covers: otherwise an entry no one can verify could make its own
    /// coverer an administrator. With no verified state (the chain's first entry is not
    /// verifiable), only an active device of the founding account covers it.
    pub fn accept(held: Option<&Membership>, conversation_id: &[u8], entries: &[(Vec<u8>, Vec<u8>)], reads: impl Fn(u16) -> bool, signers: &impl Signers, now: u64) -> Result<Accepted> {
        if entries.is_empty() {
            return Err(Error::Input);
        }
        let mut state = held.cloned();
        // The last state reached through verified entries only, and the founding account.
        let mut verified = held.cloned();
        let mut founder: Option<Vec<u8>> = None;
        let mut retired = false;
        let mut fetch: Vec<Vec<u8>> = Vec::new();
        for (encoded, signed) in entries {
            let entry = Entry::decode(encoded)?;
            if entry.conversation_id != conversation_id || signed.len() != signature::SIGNATURE {
                return Err(Error::Rejected);
            }
            let this = entry_hash(encoded, signed);
            if let Some(current) = &state {
                if let Some(held_hash) = current.heads.get(entry.seq as usize) {
                    if *held_hash != this {
                        return Ok(Accepted::Fork);
                    }
                    continue;
                }
            }
            if !reads(entry.suite) || entry.time > now.saturating_add(CLOCK_TOLERANCE) {
                return Err(Error::Rejected);
            }
            // Whether a verified entry by this signer covers the unverified entries before it.
            let covers = match (&state, &verified) {
                (None, _) => true,
                (Some(_), Some(trusted)) => trusted.role(&entry.signer_account_id) == Some(Role::Administrator),
                (Some(_), None) => founder.as_ref() == Some(&entry.signer_account_id),
            };
            let next = Membership::apply(state.as_ref(), &entry, this)?;
            if entry.seq == 0 {
                founder = Some(entry.signer_account_id.clone());
            }
            match signers.signer(&entry)? {
                Signer::Active(identity) => {
                    if !signature::verify(&identity, PURPOSE, encoded, signed) {
                        return Err(Error::Rejected);
                    }
                    if covers {
                        retired = false;
                    }
                    if !retired {
                        verified = Some(next.clone());
                    }
                }
                Signer::Retired => retired = true,
                Signer::Fetch => {
                    if !fetch.contains(&entry.signer_account_id) {
                        fetch.push(entry.signer_account_id.clone());
                    }
                }
            }
            state = Some(next);
        }
        if !fetch.is_empty() {
            return Ok(Accepted::Fetch(fetch));
        }
        if retired {
            return Err(Error::Rejected);
        }
        state.map(Accepted::Applied).ok_or(Error::Input)
    }

    /// The record kept in the store. It is read back without checking signatures again.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![RECORD_VERSION, u8::from(self.forked)];
        out.extend_from_slice(&vec(&self.conversation_id));
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.time.to_be_bytes());
        out.push(self.members.len() as u8);
        for (account_id, role) in &self.members {
            out.extend_from_slice(&vec(account_id));
            out.push(role.byte());
        }
        out.extend_from_slice(&(self.former.len() as u32).to_be_bytes());
        for account_id in &self.former {
            out.extend_from_slice(&vec(account_id));
        }
        out.extend_from_slice(&(self.heads.len() as u32).to_be_bytes());
        for head in &self.heads {
            out.extend_from_slice(head);
        }
        out
    }

    pub fn decode(record: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(record);
        if reader.u8()? != RECORD_VERSION {
            return Err(Error::Input);
        }
        let forked = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Input),
        };
        let conversation_id = reader.vec(CONVERSATION_ID_MIN, CONVERSATION_ID_MAX)?.to_vec();
        let seq = reader.u32()?;
        let time = reader.u64()?;
        let count = reader.u8()? as usize;
        if count > MEMBERS_MAX {
            return Err(Error::Input);
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
            members.push((account_id, Role::from_byte(reader.u8()?)?));
        }
        let mut former = Vec::new();
        for _ in 0..reader.u32()? {
            former.push(reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec());
        }
        let mut heads = Vec::new();
        for _ in 0..reader.u32()? {
            heads.push(reader.array()?);
        }
        reader.finish()?;
        if heads.len() != seq as usize + 1 {
            return Err(Error::Input);
        }
        Ok(Self { conversation_id, seq, time, heads, members, former, forked })
    }
}
