//! Policy (section 13.3): what the root keys tell clients to require.
//!
//! A policy can retire suites, raise the minimum version, require deep steps and name the
//! log keys and witnesses. It cannot make a client write with a suite outside the set
//! compiled into it.

use crate::encoding::{vec, Reader};
use crate::keys::CLOCK_TOLERANCE;
use crate::root;
use crate::signature;
use crate::{Error, Result};

pub const PURPOSE: &[u8] = b"policy";
/// Root keys compiled into a client, and how many of them must sign a policy: losing two
/// still leaves enough to sign, and two stolen keys are not enough to forge one.
pub const ROOT_KEYS: usize = 5;
pub const ROOT_SIGNATURES: usize = 3;
pub const LIFETIME: u64 = 90 * DAY;
/// After a policy expires, a client still creates sessions for this long.
pub const GRACE: u64 = 30 * DAY;
pub const LOG_KEY_LIFETIME: u64 = 90 * DAY;

/// C2SP signature types of witness cosignatures.
pub const WITNESS_ED25519: u8 = 0x04;
pub const WITNESS_ML_DSA_44: u8 = 0x06;

const DAY: u64 = 24 * 60 * 60 * 1000;
const VERSION: u8 = 1;
const NAME_MAX: usize = 255;
const WITNESS_KEY_MAX: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKey {
    pub origin: Vec<u8>,
    /// Hybrid identity key of the log.
    pub key: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub name: Vec<u8>,
    /// Witnesses run by one organisation share this number and count once.
    pub operator: u8,
    pub signature_type: u8,
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub serial: u32,
    pub issued: u64,
    pub expires: u64,
    pub write_suites: Vec<u16>,
    pub read_suites: Vec<u16>,
    pub min_protocol_version: u8,
    /// Zero if deep steps are not required.
    pub deep_step_days: u16,
    pub log_keys: Vec<LogKey>,
    pub witnesses: Vec<Witness>,
    /// Number of operators that must have cosigned a checkpoint.
    pub witness_quorum: u8,
    /// Of those, how many with a post-quantum algorithm.
    pub witness_quorum_pq: u8,
    /// Of those, how many with both a classical and a post-quantum cosignature. With this
    /// equal to the quorum, a checkpoint needs both from every operator it counts, and
    /// neither algorithm alone is enough.
    pub witness_quorum_both: u8,
}

fn check_suites(suites: &[u16], max: usize) -> Result<()> {
    if suites.is_empty() || suites.len() > max || suites.windows(2).any(|pair| pair[0] >= pair[1]) {
        Err(Error::Input)
    } else {
        Ok(())
    }
}

fn write_suites(out: &mut Vec<u8>, suites: &[u16]) {
    out.push(suites.len() as u8);
    for suite in suites {
        out.extend_from_slice(&suite.to_be_bytes());
    }
}

fn read_suites(reader: &mut Reader) -> Result<Vec<u16>> {
    let count = reader.u8()? as usize;
    (0..count).map(|_| reader.u16()).collect()
}

impl Policy {
    fn operators(&self) -> Vec<u8> {
        let mut operators: Vec<u8> = self.witnesses.iter().map(|witness| witness.operator).collect();
        operators.sort_unstable();
        operators.dedup();
        operators
    }

    fn check(&self) -> Result<()> {
        check_suites(&self.write_suites, 16)?;
        check_suites(&self.read_suites, 32)?;
        let span = self.expires.checked_sub(self.issued).ok_or(Error::Input)?;
        let lists = (1..=4).contains(&self.log_keys.len()) && (1..=32).contains(&self.witnesses.len());
        // A suite that may be written must be readable.
        let readable = self.write_suites.iter().all(|suite| self.read_suites.contains(suite));
        let log_keys = self.log_keys.iter().all(|key| {
            key.origin.len() <= NAME_MAX && key.key.len() == signature::PUBLIC_KEY && key.not_after > key.not_before && key.not_after - key.not_before <= LOG_KEY_LIFETIME
        });
        let witnesses = self.witnesses.iter().all(|witness| witness.name.len() <= NAME_MAX && !witness.key.is_empty() && witness.key.len() <= WITNESS_KEY_MAX);
        let distinct = self.witnesses.iter().enumerate().all(|(index, witness)| self.witnesses[..index].iter().all(|other| other.key != witness.key));
        let has = |operator: &u8, signature_type: u8| self.witnesses.iter().any(|witness| witness.operator == *operator && witness.signature_type == signature_type);
        let pq_operators = self.operators().iter().filter(|operator| has(operator, WITNESS_ML_DSA_44)).count();
        let both_operators = self.operators().iter().filter(|operator| has(operator, WITNESS_ML_DSA_44) && has(operator, WITNESS_ED25519)).count();
        let quorum = self.witness_quorum >= 1
            && usize::from(self.witness_quorum) <= self.operators().len()
            && self.witness_quorum_pq <= self.witness_quorum
            && usize::from(self.witness_quorum_pq) <= pq_operators
            && self.witness_quorum_both <= self.witness_quorum
            && usize::from(self.witness_quorum_both) <= both_operators;
        if span > 0 && span <= LIFETIME && lists && readable && log_keys && witnesses && distinct && quorum {
            Ok(())
        } else {
            Err(Error::Input)
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.extend_from_slice(&self.issued.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        write_suites(&mut out, &self.write_suites);
        write_suites(&mut out, &self.read_suites);
        out.push(self.min_protocol_version);
        out.extend_from_slice(&self.deep_step_days.to_be_bytes());
        out.push(self.log_keys.len() as u8);
        for key in &self.log_keys {
            out.extend_from_slice(&vec(&key.origin));
            out.extend_from_slice(&key.key);
            out.extend_from_slice(&key.not_before.to_be_bytes());
            out.extend_from_slice(&key.not_after.to_be_bytes());
        }
        out.push(self.witnesses.len() as u8);
        for witness in &self.witnesses {
            out.extend_from_slice(&vec(&witness.name));
            out.push(witness.operator);
            out.push(witness.signature_type);
            out.extend_from_slice(&vec(&witness.key));
        }
        out.push(self.witness_quorum);
        out.push(self.witness_quorum_pq);
        out.push(self.witness_quorum_both);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        if reader.u8()? != VERSION {
            return Err(Error::Input);
        }
        let serial = reader.u32()?;
        let issued = reader.u64()?;
        let expires = reader.u64()?;
        let write_suites = read_suites(&mut reader)?;
        let read_suites = read_suites(&mut reader)?;
        let min_protocol_version = reader.u8()?;
        let deep_step_days = reader.u16()?;
        let mut log_keys = Vec::new();
        for _ in 0..reader.u8()? {
            log_keys.push(LogKey { origin: reader.vec(0, NAME_MAX)?.to_vec(), key: reader.bytes(signature::PUBLIC_KEY)?.to_vec(), not_before: reader.u64()?, not_after: reader.u64()? });
        }
        let mut witnesses = Vec::new();
        for _ in 0..reader.u8()? {
            witnesses.push(Witness { name: reader.vec(0, NAME_MAX)?.to_vec(), operator: reader.u8()?, signature_type: reader.u8()?, key: reader.vec(1, WITNESS_KEY_MAX)?.to_vec() });
        }
        let policy = Self { serial, issued, expires, write_suites, read_suites, min_protocol_version, deep_step_days, log_keys, witnesses, witness_quorum: reader.u8()?, witness_quorum_pq: reader.u8()?, witness_quorum_both: reader.u8()? };
        reader.finish()?;
        policy.check()?;
        Ok(policy)
    }

    /// Suites the client writes with: those of its compiled-in floor that the policy lists.
    pub fn write_suites_for(&self, floor: &[u16]) -> Vec<u16> {
        floor.iter().copied().filter(|suite| self.write_suites.contains(suite)).collect()
    }

    pub fn may_read(&self, suite: u16) -> bool {
        self.read_suites.contains(&suite)
    }

    /// Whether new sessions may still be created under this policy.
    pub fn allows_new_sessions(&self, now: u64) -> bool {
        now <= self.expires.saturating_add(GRACE)
    }

    /// Whether the witnesses at these positions of the list, whose cosignatures the caller
    /// has verified, make a quorum. An operator counts once however many of its witnesses
    /// signed, and a witness of an unknown type counts for nothing. The three thresholds
    /// are all required: nothing falls back to fewer or weaker cosignatures.
    pub fn quorum_met(&self, cosigned: &[usize]) -> bool {
        let (mut classical, mut post_quantum): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
        for witness in cosigned.iter().filter_map(|index| self.witnesses.get(*index)) {
            let operators = match witness.signature_type {
                WITNESS_ED25519 => &mut classical,
                WITNESS_ML_DSA_44 => &mut post_quantum,
                _ => continue,
            };
            if !operators.contains(&witness.operator) {
                operators.push(witness.operator);
            }
        }
        let both = classical.iter().filter(|operator| post_quantum.contains(operator)).count();
        let any = classical.len() + post_quantum.len() - both;
        any >= usize::from(self.witness_quorum) && post_quantum.len() >= usize::from(self.witness_quorum_pq) && both >= usize::from(self.witness_quorum_both)
    }
}

/// A policy with the root signatures it travels with.
pub struct Signed {
    pub policy: Vec<u8>,
    /// Index of the root key and its signature.
    pub signatures: Vec<(u8, Vec<u8>)>,
}

impl Signed {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.signatures.len() > ROOT_KEYS || self.signatures.iter().any(|(_, signed)| signed.len() != root::SIGNATURE) {
            return Err(Error::Input);
        }
        let mut out = vec(&self.policy);
        out.push(self.signatures.len() as u8);
        for (index, signed) in &self.signatures {
            out.push(*index);
            out.extend_from_slice(signed);
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let policy = reader.vec(1, 1 << 20)?.to_vec();
        let count = reader.u8()? as usize;
        if count > ROOT_KEYS {
            return Err(Error::Input);
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push((reader.u8()?, reader.bytes(root::SIGNATURE)?.to_vec()));
        }
        reader.finish()?;
        Ok(Self { policy, signatures })
    }
}

/// Accepts a policy: at least three of the client's five root keys have signed it, its serial is
/// not lower than the one the client holds, and it is in force.
pub fn accept(signed: &[u8], roots: &[Vec<u8>], held_serial: u32, now: u64) -> Result<Policy> {
    if roots.len() != ROOT_KEYS
        || roots.iter().any(|key| key.len() != root::PUBLIC_KEY)
        || roots.iter().enumerate().any(|(index, key)| roots[..index].contains(key))
    {
        return Err(Error::Input);
    }
    let signed = Signed::decode(signed)?;
    let policy = Policy::decode(&signed.policy)?;
    let mut valid = Vec::new();
    for (index, signature) in &signed.signatures {
        let key = roots.get(usize::from(*index)).ok_or(Error::Rejected)?;
        if !valid.contains(index) && root::verify(key, PURPOSE, &signed.policy, signature) {
            valid.push(*index);
        }
    }
    let in_force = policy.issued <= now.saturating_add(CLOCK_TOLERANCE) && now <= policy.expires.saturating_add(CLOCK_TOLERANCE);
    if valid.len() >= ROOT_SIGNATURES && policy.serial >= held_serial && in_force {
        Ok(policy)
    } else {
        Err(Error::Rejected)
    }
}
