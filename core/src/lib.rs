//! EC-PQAI version 1.
//!
//! Framing, key derivation, padding, message objects, the key schedule of a session, history
//! capsules and attachment streams are checked against the vectors of the Python reference in
//! `reference/`. Key encapsulation and signatures are checked against vectors written with an
//! independent JavaScript implementation (`tests/pq-vectors.mjs`). FrodoKEM is checked against the
//! known answers of its reference package. Published keys and the session setup are checked
//! for their encodings against the Python reference and end to end between two devices.

#![deny(unsafe_code)]

pub mod content;
pub mod encoding;
pub mod files;
pub mod frodo;
pub mod history;
pub mod kem;
pub mod keys;
pub mod padding;
pub mod primitives;
pub mod session;
pub mod setup;
pub mod signature;

/// Identifier of suite EC-PQAI-1.
pub const SUITE: u16 = 0x0001;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    /// A length or a field is outside what the specification allows.
    Input,
    /// Authentication failed: a tag, a commitment or a hash does not match.
    Rejected,
    /// A private key does not derive the public key stored with it.
    KeyMismatch,
}

pub type Result<T> = core::result::Result<T, Error>;
