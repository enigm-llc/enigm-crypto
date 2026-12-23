//! EC-PQAI version 1.
//!
//! Framing, key derivation, padding, message objects, the key schedule of a session, history
//! capsules and attachment streams are checked against the vectors of the Python reference in
//! `reference/`. Key encapsulation and signatures are checked against vectors written with an
//! independent JavaScript implementation (`tests/pq-vectors.mjs`). FrodoKEM is checked against the
//! known answers of its reference package. Published keys and the session setup are checked
//! for their encodings against the Python reference and end to end between two devices, and so
//! are packets, the two sides of a session, messages to several devices, the history
//! keyring, device lists, root signatures, the policy, transparency proofs and checkpoints,
//! device linking, the encrypted store, and the device and client layers that tie them
//! together.

#![deny(unsafe_code)]

pub mod api;
pub mod checkpoint;
#[cfg(feature = "messaging")]
pub mod client;
pub mod content;
#[cfg(feature = "messaging")]
pub mod device;
pub mod devices;
pub mod encoding;
#[cfg(feature = "frodo")]
pub mod envelope;
#[cfg(feature = "messaging")]
pub mod ffi;
pub mod files;
#[cfg(feature = "frodo")]
pub mod frodo;
pub mod history;
pub mod kem;
pub mod linking;
pub mod log;
pub mod keys;
pub mod membership;
pub mod memory;
#[cfg(feature = "frodo")]
pub mod message;
#[cfg(feature = "frodo")]
pub mod packet;
pub mod padding;
pub mod policy;
pub mod primitives;
#[cfg(feature = "messaging")]
pub mod random;
#[cfg(feature = "frodo")]
pub mod receiving;
#[cfg(feature = "frodo")]
pub mod sending;
pub mod root;
pub mod session;
#[cfg(feature = "frodo")]
pub mod setup;
pub mod signature;
#[cfg(feature = "messaging")]
pub mod store;
pub mod transparency;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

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
    /// The packet cannot be processed yet: keep it and try again after later packets.
    Waiting,
    /// The operation is not allowed in the current state of the session.
    State,
    /// The database could not be read or written.
    Storage,
    /// The processor has no AES instructions (section 14.4).
    Unsupported,
}

pub type Result<T> = core::result::Result<T, Error>;
