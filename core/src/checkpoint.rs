//! Checkpoints (section 12.2): C2SP signed notes with the log's signature and the
//! cosignatures of witnesses.
//!
//! Formats follow c2sp.org/signed-note, tlog-checkpoint and tlog-cosignature. Extension
//! lines are not accepted: the log does not write them and ML-DSA-44 cosignatures do not
//! cover them.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::keys::CLOCK_TOLERANCE;
use crate::policy::{Policy, WITNESS_ED25519, WITNESS_ML_DSA_44};
use crate::signature;
use crate::transparency::{verify_consistency, Hash};
use crate::{Error, Result};

pub const PURPOSE: &[u8] = b"checkpoint";
/// A cosignature older than this does not count.
pub const FRESHNESS: u64 = 24 * 60 * 60 * 1000;
/// Signature type of the log's hybrid signature: the unassigned type followed by a label.
pub const LOG_SIGNATURE_TYPE: &[u8] = b"\xffEC-PQAI v1 checkpoint";

const SIGNATURES_MAX: usize = 48;
const NOTE_MAX: usize = 1 << 20;
const ML_DSA_44_PUBLIC_KEY: usize = 1312;
const ML_DSA_44_SIGNATURE: usize = 2420;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
}

impl Checkpoint {
    /// The note text: three lines, each ended by a newline.
    pub fn text(&self) -> String {
        format!("{}\n{}\n{}\n", self.origin, self.size, base64_encode(&self.root))
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let value = chunk.iter().fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte)) << (8 * (3 - chunk.len()));
        for position in 0..4 {
            if position <= chunk.len() {
                out.push(char::from(ALPHABET[(value >> (18 - 6 * position)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Standard base64 with padding. Anything that is not the canonical encoding is refused.
pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(Error::Input);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let padding = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 || (padding > 0 && !last) {
            return Err(Error::Input);
        }
        let mut value = 0u32;
        for byte in &chunk[..4 - padding] {
            let digit = ALPHABET.iter().position(|letter| letter == byte).ok_or(Error::Input)?;
            value = (value << 6) | digit as u32;
        }
        value <<= 6 * padding;
        // Bits that the padding leaves unused must be zero.
        if value & ((1u32 << (8 * padding)) - 1) != 0 {
            return Err(Error::Input);
        }
        out.extend_from_slice(&value.to_be_bytes()[1..4 - padding]);
    }
    Ok(out)
}

pub fn key_id(name: &str, signature_type: &[u8], public_key: &[u8]) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(b"\n");
    hasher.update(signature_type);
    hasher.update(public_key);
    let digest = hasher.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

fn decimal(text: &str) -> Result<u64> {
    let canonical = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    if canonical {
        text.parse().map_err(|_| Error::Input)
    } else {
        Err(Error::Input)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && !name.chars().any(|c| c.is_whitespace() || c == '+' || c.is_control())
}

/// A signed note taken apart. Nothing in it has been verified.
pub struct Note<'a> {
    pub checkpoint: Checkpoint,
    pub text: &'a str,
    /// Key name, key identifier and the bytes after it.
    pub signatures: Vec<(&'a str, u32, Vec<u8>)>,
}

impl<'a> Note<'a> {
    pub fn parse(note: &'a [u8]) -> Result<Self> {
        if note.len() > NOTE_MAX {
            return Err(Error::Input);
        }
        let note = core::str::from_utf8(note).map_err(|_| Error::Input)?;
        if note.chars().any(|c| c.is_control() && c != '\n') {
            return Err(Error::Input);
        }
        let split = note.rfind("\n\n").ok_or(Error::Input)?;
        let (text, lines) = (&note[..split + 1], &note[split + 2..]);

        let mut fields = text.strip_suffix('\n').ok_or(Error::Input)?.split('\n');
        let (origin, size, root) = (fields.next().ok_or(Error::Input)?, fields.next().ok_or(Error::Input)?, fields.next().ok_or(Error::Input)?);
        if fields.next().is_some() || !valid_name(origin) {
            return Err(Error::Input);
        }
        let root: Hash = base64_decode(root)?.try_into().map_err(|_| Error::Input)?;
        let checkpoint = Checkpoint { origin: origin.to_string(), size: decimal(size)?, root };

        let mut signatures: Vec<(&str, u32, Vec<u8>)> = Vec::new();
        for line in lines.strip_suffix('\n').ok_or(Error::Input)?.split('\n') {
            let rest = line.strip_prefix("\u{2014} ").ok_or(Error::Input)?;
            let (name, encoded) = rest.split_once(' ').ok_or(Error::Input)?;
            let bytes = base64_decode(encoded)?;
            if !valid_name(name) || bytes.len() < 4 || signatures.len() >= SIGNATURES_MAX {
                return Err(Error::Input);
            }
            let id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if signatures.iter().any(|(other, other_id, _)| *other == name && *other_id == id) {
                return Err(Error::Input);
            }
            signatures.push((name, id, bytes[4..].to_vec()));
        }
        Ok(Self { checkpoint, text, signatures })
    }

    fn signature(&self, name: &str, id: u32) -> Option<&[u8]> {
        self.signatures.iter().find(|(other, other_id, _)| *other == name && *other_id == id).map(|(_, _, bytes)| &bytes[..])
    }
}

fn timestamp(signature: &[u8]) -> Result<(u64, &[u8])> {
    if signature.len() < 8 {
        return Err(Error::Rejected);
    }
    let (time, rest) = signature.split_at(8);
    Ok((u64::from_be_bytes(time.try_into().map_err(|_| Error::Rejected)?), rest))
}

/// The message an ML-DSA-44 cosigner signs for a checkpoint.
pub fn cosigned_subtree(cosigner: &str, seconds: u64, checkpoint: &Checkpoint) -> Vec<u8> {
    let mut out = b"subtree/v1\n\0".to_vec();
    out.push(cosigner.len() as u8);
    out.extend_from_slice(cosigner.as_bytes());
    out.extend_from_slice(&seconds.to_be_bytes());
    out.push(checkpoint.origin.len() as u8);
    out.extend_from_slice(checkpoint.origin.as_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&checkpoint.size.to_be_bytes());
    out.extend_from_slice(&checkpoint.root);
    out
}

/// The message an Ed25519 cosigner signs for a checkpoint.
pub fn cosigned_text(seconds: u64, checkpoint: &Checkpoint) -> Vec<u8> {
    format!("cosignature/v1\ntime {seconds}\n{}", checkpoint.text()).into_bytes()
}

/// Verifies one cosignature and returns the time it states, in seconds.
fn cosignature(name: &str, signature_type: u8, key: &[u8], bytes: &[u8], checkpoint: &Checkpoint) -> Result<u64> {
    let (seconds, value) = timestamp(bytes)?;
    let valid = match signature_type {
        WITNESS_ED25519 => enigm_crypto_native::ed25519_verify_cofactorless(key, &cosigned_text(seconds, checkpoint), value),
        WITNESS_ML_DSA_44 => {
            if key.len() != ML_DSA_44_PUBLIC_KEY || value.len() != ML_DSA_44_SIGNATURE {
                return Err(Error::Rejected);
            }
            let key = EncodedVerifyingKey::<MlDsa44>::try_from(key).map_err(|_| Error::Rejected)?;
            let encoded = EncodedSignature::<MlDsa44>::try_from(value).map_err(|_| Error::Rejected)?;
            let decoded = Signature::<MlDsa44>::decode(&encoded).ok_or(Error::Rejected)?;
            VerifyingKey::<MlDsa44>::decode(&key).verify_with_context(&cosigned_subtree(name, seconds, checkpoint), b"", &decoded)
        }
        _ => false,
    };
    if valid {
        Ok(seconds)
    } else {
        Err(Error::Rejected)
    }
}

/// Verifies one cosignature of a witness over a checkpoint and returns the time it states,
/// in seconds. `value` is what follows the key identifier in the signature line.
pub fn verify_cosignature(name: &str, signature_type: u8, key: &[u8], value: &[u8], checkpoint: &Checkpoint) -> Result<u64> {
    cosignature(name, signature_type, key, value, checkpoint)
}

/// The witnesses of the policy that have cosigned the note, by position in the policy, with
/// the time each cosignature states in seconds. A cosignature of a key the policy names that
/// does not verify condemns the whole note.
pub fn cosigners(note: &Note, policy: &Policy) -> Result<Vec<(usize, u64)>> {
    let mut found = Vec::new();
    for (index, witness) in policy.witnesses.iter().enumerate() {
        let Ok(name) = core::str::from_utf8(&witness.name) else {
            continue;
        };
        if witness.signature_type != WITNESS_ED25519 && witness.signature_type != WITNESS_ML_DSA_44 {
            continue;
        }
        let Some(bytes) = note.signature(name, key_id(name, &[witness.signature_type], &witness.key)) else {
            continue;
        };
        found.push((index, cosignature(name, witness.signature_type, &witness.key, bytes, &note.checkpoint)?));
    }
    Ok(found)
}

/// Section 12.3, the part about signatures: the log key named by the policy has signed, and
/// a quorum of witness operators have cosigned within the last 24 hours. `now` is in
/// milliseconds.
pub fn verify(note: &[u8], policy: &Policy, now: u64) -> Result<Checkpoint> {
    let note = Note::parse(note)?;
    let checkpoint = &note.checkpoint;

    let signed_by_log = policy.log_keys.iter().any(|log| {
        let current = log.not_before <= now.saturating_add(CLOCK_TOLERANCE) && now <= log.not_after.saturating_add(CLOCK_TOLERANCE);
        current
            && log.origin == checkpoint.origin.as_bytes()
            && note.signature(&checkpoint.origin, key_id(&checkpoint.origin, LOG_SIGNATURE_TYPE, &log.key)).is_some_and(|value| signature::verify(&log.key, PURPOSE, note.text.as_bytes(), value))
    });
    if !signed_by_log {
        return Err(Error::Rejected);
    }

    let mut cosigned = Vec::new();
    for (index, seconds) in cosigners(&note, policy)? {
        let time = seconds.saturating_mul(1000);
        if time <= now.saturating_add(CLOCK_TOLERANCE) && now.saturating_sub(time) <= FRESHNESS {
            cosigned.push(index);
        }
    }
    if policy.quorum_met(&cosigned) {
        Ok(note.checkpoint)
    } else {
        Err(Error::Rejected)
    }
}

/// Whether a verified checkpoint may replace the one the client holds: never a smaller
/// tree, never another root for the same size, and a proof that the new tree extends the
/// old one.
pub fn extends(held: &Checkpoint, new: &Checkpoint, proof: &[Hash]) -> Result<()> {
    if held.origin != new.origin {
        return Err(Error::Rejected);
    }
    verify_consistency(held.size, new.size, &held.root, &new.root, proof)
}
