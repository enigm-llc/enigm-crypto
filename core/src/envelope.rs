//! One-shot envelopes (appendix A): one payload encrypted to a published key, signed by the
//! sender, without a session.
//!
//! The construction is the session setup with another label, a context chosen by the caller
//! in the transcript, and the payload in the sealed part.

use zeroize::Zeroizing;

use crate::encoding::{frame, hash, label};
use crate::keys::{SetupKey, SetupPrivateKey, CLOCK_TOLERANCE};
use crate::primitives::{equal, open as aead_open, seal as aead_seal};
use crate::session::setup_keys;
use crate::setup::{Header, Randomness, HEADER};
use crate::{frodo, kem, signature, Error, Result};

pub const PURPOSE: &[u8] = b"envelope";
pub const PAYLOAD_MAX: usize = 1 << 20;

fn transcript(header: &[u8], recipient_identity_key_id: &[u8; 32], context: &[u8]) -> [u8; 64] {
    hash(&frame(&[&label("envelope"), header, recipient_identity_key_id, context]))
}

fn signed_message(th: &[u8; 64], sender_identity_key_id: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    frame(&[th, sender_identity_key_id, &hash(payload)])
}

/// The recipient: the identity the caller expects, and a key that identity has signed.
pub struct Recipient<'a> {
    pub identity_public_key: &'a [u8],
    pub key: &'a SetupKey,
    pub key_signature: &'a [u8],
}

/// Encrypts `payload` for the recipient. `context` names the application, the purpose and
/// the objects involved; the receiver must give the same one.
pub fn seal(identity: &signature::PrivateKey, identity_public_key: &[u8], recipient: &Recipient, context: &[u8], payload: &[u8], created: u64, randomness: &Randomness) -> Result<Vec<u8>> {
    if payload.len() > PAYLOAD_MAX {
        return Err(Error::Input);
    }
    if !recipient.key.verify(recipient.identity_public_key, recipient.key_signature) || !recipient.key.owner.valid_at(created) {
        return Err(Error::Rejected);
    }
    let recipient_identity_key_id = signature::identity_key_id(recipient.identity_public_key)?;
    let sender_identity_key_id = signature::identity_key_id(identity_public_key)?;
    let ss_x = kem::x25519(&randomness.ephemeral, &recipient.key.x25519)?;
    let (ml_kem_ct, ss_m) = kem::ml_kem_encapsulate(&recipient.key.ml_kem, &randomness.ml_kem)?;
    let (frodo_ct, ss_f) = frodo::encapsulate(&recipient.key.frodo, &randomness.frodo)?;
    let header = Header { setup_key_id: recipient.key.id()?, receive_key_id: [0u8; 32], ephemeral: kem::x25519_public_key(&randomness.ephemeral)?, ml_kem_ct, frodo_ct, created, flags: 0, nonce: randomness.nonce }.encode()?;
    let th = transcript(&header, &recipient_identity_key_id, context);
    let key = setup_keys(&th, &ss_x[..], &ss_m[..], &ss_f[..], &[], &[]).seal_key;
    let signed = signature::sign(identity, identity_public_key, PURPOSE, &signed_message(&th, &sender_identity_key_id, payload), &randomness.signature)?;
    let mut plain = Zeroizing::new(sender_identity_key_id.to_vec());
    plain.extend_from_slice(&signed);
    plain.extend_from_slice(payload);
    let mut out = header;
    out.extend_from_slice(&aead_seal(&key[..], &randomness.nonce, &th, &plain)?);
    Ok(out)
}

/// An envelope that decrypted. The payload is released once the sender is verified.
pub struct Opened {
    /// For the caller's record of envelopes already accepted.
    pub transcript: [u8; 64],
    /// The identity that claims to have sent it.
    pub sender_identity_key_id: [u8; 32],
    signed: Vec<u8>,
    payload: Zeroizing<Vec<u8>>,
}

/// Decrypts an envelope with the private part of the key it was made for.
pub fn open(envelope: &[u8], own_identity_public_key: &[u8], key: &SetupKey, private: &SetupPrivateKey, context: &[u8], now: u64) -> Result<Opened> {
    if envelope.len() < HEADER {
        return Err(Error::Input);
    }
    let (header, sealed) = envelope.split_at(HEADER);
    let decoded = Header::decode(header)?;
    let usable = decoded.flags == 0 && decoded.receive_key_id == [0u8; 32] && equal(&decoded.setup_key_id, &key.id()?) && decoded.created <= now.saturating_add(CLOCK_TOLERANCE) && key.owner.valid_at(decoded.created);
    if !usable {
        return Err(Error::Input);
    }
    let (frodo_public_key, frodo_private_key) = frodo::keypair(&private.frodo)?;
    if !equal(&kem::x25519_public_key(&private.x25519)?, &key.x25519) || !equal(&frodo_public_key, &key.frodo) {
        return Err(Error::KeyMismatch);
    }
    let ss_x = kem::x25519(&private.x25519, &decoded.ephemeral)?;
    let ss_m = kem::ml_kem_decapsulate(&private.ml_kem, &key.ml_kem, &decoded.ml_kem_ct)?;
    let ss_f = frodo::decapsulate(&frodo_private_key, &decoded.frodo_ct)?;
    let th = transcript(header, &signature::identity_key_id(own_identity_public_key)?, context);
    let seal_key = setup_keys(&th, &ss_x[..], &ss_m[..], &ss_f[..], &[], &[]).seal_key;
    let plain = aead_open(&seal_key[..], &decoded.nonce, &th, sealed)?;
    if plain.len() < 32 + signature::SIGNATURE {
        return Err(Error::Rejected);
    }
    let mut sender_identity_key_id = [0u8; 32];
    sender_identity_key_id.copy_from_slice(&plain[..32]);
    Ok(Opened { transcript: th, sender_identity_key_id, signed: plain[32..32 + signature::SIGNATURE].to_vec(), payload: Zeroizing::new(plain[32 + signature::SIGNATURE..].to_vec()) })
}

impl Opened {
    /// `sender_identity_public_key` is the key with the identifier the envelope names,
    /// from wherever the caller verifies identities.
    pub fn verify(self, sender_identity_public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let matches = signature::identity_key_id(sender_identity_public_key).is_ok_and(|id| equal(&id, &self.sender_identity_key_id));
        if !matches || !signature::verify(sender_identity_public_key, PURPOSE, &signed_message(&self.transcript, &self.sender_identity_key_id, &self.payload), &self.signed) {
            return Err(Error::Rejected);
        }
        Ok(self.payload)
    }
}
