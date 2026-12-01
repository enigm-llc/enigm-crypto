//! EC-PQAI version 1.
//!
//! This crate holds the parts of the protocol that use only symmetric primitives: framing,
//! key derivation, padding, message objects, the key schedule of a session, history capsules
//! and attachment streams. Key encapsulation and signatures are added on top of it and enter
//! here as shared secrets and encoded structures.
//!
//! Every function is checked against the vectors of the Python reference in `reference/`.

#![forbid(unsafe_code)]

pub mod content;
pub mod encoding;
pub mod files;
pub mod history;
pub mod padding;
pub mod primitives;
pub mod session;

/// Identifier of suite EC-PQAI-1.
pub const SUITE: u16 = 0x0001;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    /// A length or a field is outside what the specification allows.
    Input,
    /// Authentication failed: a tag, a commitment or a hash does not match.
    Rejected,
}

pub type Result<T> = core::result::Result<T, Error>;
