//! The interface of the core as bytes: one call with an operation number and framed
//! arguments, one framed result. The C interface and the TypeScript layer are thin wrappers
//! around it.
//!
//! Every argument and every result is a list of byte strings, each preceded by its length
//! (`frame`). Numbers are eight bytes, big-endian; a flag is one byte; a list is a frame
//! inside a field.
//!
//! Operations below 100 need no device and no store. They are also built without the
//! `messaging` feature, for places that only verify.

#[cfg(feature = "messaging")]
use std::path::Path;

use crate::checkpoint;
use crate::devices::{verification_code, DeviceList};
use crate::encoding::{frame, unframe};
use crate::policy::{self, Policy};
use zeroize::Zeroizing;

use crate::signature;
use crate::{Error, Result};
#[cfg(feature = "frodo")]
use crate::{
    envelope,
    keys::{Owner, SetupKey, SetupPrivateKey},
    setup::Randomness,
};
use crate::transparency::{self, AccountProof, AccountState, Ancestor, Hash, MapProof};
use crate::{log, membership, root};
#[cfg(feature = "messaging")]
use crate::{
    client::{Action, Client, Notice, Published},
    device::{Delivery, Peer},
    files,
    linking::LinkCode,
    message::Content,
    primitives, random,
    store::Store,
};

pub mod op {
    pub const IDENTITY_KEY_ID: u16 = 1;
    pub const VERIFY_SIGNATURE: u16 = 2;
    pub const VERIFICATION_CODE: u16 = 3;
    pub const POLICY_ACCEPT: u16 = 4;
    pub const CHECKPOINT_VERIFY: u16 = 5;
    pub const DEVICE_LIST_VERIFY: u16 = 6;
    pub const IDENTITY_PUBLIC_KEY: u16 = 7;
    pub const SIGN: u16 = 8;
    pub const SETUP_KEY_CREATE: u16 = 9;
    pub const ENVELOPE_SEAL: u16 = 10;
    pub const ENVELOPE_SENDER: u16 = 11;
    pub const ENVELOPE_OPEN: u16 = 12;

    pub const LOG_HASHES: u16 = 20;
    pub const LOG_LEAF: u16 = 21;
    pub const LOG_TREE_ROOT: u16 = 22;
    pub const LOG_INCLUSION_PROOF: u16 = 23;
    pub const LOG_CONSISTENCY_PROOF: u16 = 24;
    pub const LOG_MAP_ROOT: u16 = 25;
    pub const LOG_MAP_PROOF: u16 = 26;
    pub const LOG_SIGN_CHECKPOINT: u16 = 27;
    pub const LOG_WITNESS_ANSWER: u16 = 28;
    pub const ACCOUNT_PROOF_VERIFY: u16 = 29;
    pub const ROOT_PUBLIC_KEY: u16 = 30;
    pub const ROOT_SIGN_POLICY: u16 = 31;
    pub const POLICY_ENCODE: u16 = 32;
    pub const POLICY_ASSEMBLE: u16 = 33;
    pub const PUBLISHED_KEY_VERIFY: u16 = 34;
    pub const OBJECT_INSPECT: u16 = 35;
    pub const LOG_NODE_HASH: u16 = 36;
    pub const LOG_MAP_NODE: u16 = 37;
    pub const MEMBERSHIP_INSPECT: u16 = 38;

    pub const CREATE: u16 = 100;
    pub const JOIN: u16 = 101;
    pub const OPEN: u16 = 102;
    pub const CLOSE: u16 = 103;
    pub const STATE: u16 = 104;
    pub const MAINTENANCE: u16 = 110;
    pub const ACCEPT_POLICY: u16 = 111;
    pub const ACCEPT_CHECKPOINT: u16 = 112;
    pub const ACCEPT_LIST: u16 = 113;
    pub const ACCEPT_KEYS: u16 = 114;
    pub const RECIPIENTS: u16 = 115;
    pub const PREPARE_SESSION: u16 = 116;
    pub const SEND: u16 = 117;
    pub const SEND_REMAINING: u16 = 118;
    pub const ACCEPTED: u16 = 119;
    pub const RECEIVE: u16 = 120;
    pub const RECEIVE_DETACHED: u16 = 121;
    pub const RETRY: u16 = 122;
    pub const READ: u16 = 123;
    pub const READ_HISTORY: u16 = 124;
    pub const LATE_CAPSULE: u16 = 125;
    pub const FORGET: u16 = 126;
    pub const RECEIVE_DELETED: u16 = 127;
    pub const WAITING_SESSIONS: u16 = 128;
    pub const RETRY_DETACHED: u16 = 129;
    pub const LINK_CODE: u16 = 130;
    pub const LINK_OFFER: u16 = 131;
    pub const LINK_ACCEPT: u16 = 132;
    pub const LINK_DIGITS: u16 = 133;
    pub const LINK_FINISH: u16 = 134;
    pub const REMOVE_DEVICE: u16 = 135;
    pub const ROTATE_HISTORY: u16 = 140;
    pub const CONFIRM_HISTORY: u16 = 141;
    pub const VERIFICATION: u16 = 142;
    pub const VERIFY_SCANNED: u16 = 143;
    pub const SET_VERIFIED: u16 = 144;
    pub const IS_VERIFIED: u16 = 145;
    pub const EXPORT_VERIFIED: u16 = 146;
    pub const IMPORT_VERIFIED: u16 = 147;
    pub const ALERTED: u16 = 150;
    pub const CLEAR_ALERT: u16 = 151;
    pub const RECOVER_FROM_RESTORE: u16 = 152;
    pub const CHECK_OWN_ACCOUNT: u16 = 153;
    pub const ASK_FOR_SESSION: u16 = 154;
    pub const EMPTY_ACCOUNT: u16 = 155;
    pub const ACCOUNT_EMPTIED: u16 = 156;
    pub const PROVE_DEVICE: u16 = 157;
    pub const FILE_ENCRYPT: u16 = 160;
    pub const FILE_DECRYPT: u16 = 161;
    pub const MEMBERSHIP_SIGN: u16 = 170;
    pub const MEMBERSHIP_ACCEPT: u16 = 171;
    pub const MEMBERSHIP: u16 = 172;
    pub const MEMBERSHIP_OBSERVE: u16 = 173;
    pub const MEMBERSHIP_FORGET: u16 = 174;
}

/// The operations that work on public data only. Any other, one added later as well, is taken to
/// handle secrets, and a fixed region of the stack is erased after it.
pub fn is_public(operation: u16) -> bool {
    matches!(
        operation,
        op::IDENTITY_KEY_ID..=op::DEVICE_LIST_VERIFY | op::LOG_HASHES..=op::LOG_MAP_PROOF | op::LOG_WITNESS_ANSWER | op::ACCOUNT_PROOF_VERIFY | op::POLICY_ENCODE..=op::MEMBERSHIP_INSPECT
    )
}

/// Status codes of a call.
pub fn status(error: Error) -> u8 {
    match error {
        Error::Input => 1,
        Error::Rejected => 2,
        Error::KeyMismatch => 3,
        Error::Waiting => 4,
        Error::State => 5,
        Error::Storage => 6,
        Error::Unsupported => 7,
    }
}

fn small(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::Input)
}

fn byte(value: u64) -> Result<u8> {
    u8::try_from(value).map_err(|_| Error::Input)
}

/// Keys and values of the account map, 32 bytes each, one pair after another.
fn map_entries(data: &[u8]) -> Result<Vec<(Hash, Hash)>> {
    let flat = hashes(data)?;
    if flat.len() % 2 != 0 {
        return Err(Error::Input);
    }
    Ok(flat.chunks_exact(2).map(|pair| (pair[0], pair[1])).collect())
}

/// A root private key: identity seeds, then the three SLH-DSA seeds.
fn root_key(seeds: &[u8]) -> Result<root::PrivateKey> {
    let mut reader = crate::encoding::Reader::new(seeds);
    let key = root::PrivateKey { hybrid: signature::PrivateKey { ed25519: Zeroizing::new(reader.array()?), ml_dsa: Zeroizing::new(reader.array()?) }, slh_dsa: Zeroizing::new(reader.array()?) };
    reader.finish()?;
    Ok(key)
}

/// An identity private key: the Ed25519 seed followed by the ML-DSA seed.
fn identity(seeds: &[u8]) -> Result<signature::PrivateKey> {
    let mut reader = crate::encoding::Reader::new(seeds);
    let key = signature::PrivateKey { ed25519: Zeroizing::new(reader.array()?), ml_dsa: Zeroizing::new(reader.array()?) };
    reader.finish()?;
    Ok(key)
}

/// The private part of a setup key: X25519 key, ML-KEM seed, FrodoKEM randomness.
#[cfg(feature = "frodo")]
fn setup_private_key(bytes: &[u8]) -> Result<SetupPrivateKey> {
    let mut reader = crate::encoding::Reader::new(bytes);
    let key = SetupPrivateKey { x25519: Zeroizing::new(reader.array()?), ml_kem: Zeroizing::new(reader.array()?), frodo: Zeroizing::new(reader.array()?) };
    reader.finish()?;
    Ok(key)
}

#[cfg(feature = "messaging")]
/// What a caller holds between calls.
#[derive(Default)]
pub struct Session {
    client: Option<Client>,
}

#[cfg_attr(not(feature = "messaging"), allow(dead_code))]
struct Arguments<'a>(Vec<&'a [u8]>);

#[cfg_attr(not(feature = "messaging"), allow(dead_code))]
impl<'a> Arguments<'a> {
    fn parse(input: &'a [u8], count: usize) -> Result<Self> {
        let parts = unframe(input)?;
        if parts.len() != count {
            return Err(Error::Input);
        }
        Ok(Self(parts))
    }

    fn bytes(&self, index: usize) -> &'a [u8] {
        self.0[index]
    }

    fn array<const N: usize>(&self, index: usize) -> Result<[u8; N]> {
        self.0[index].try_into().map_err(|_| Error::Input)
    }

    fn number(&self, index: usize) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array(index)?))
    }

    fn flag(&self, index: usize) -> Result<bool> {
        match self.0[index] {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Error::Input),
        }
    }

    #[cfg(feature = "messaging")]
    fn peer(&self, index: usize) -> Result<Peer> {
        Ok(Peer { account_id: self.0[index].to_vec(), device_id: self.array(index + 1)? })
    }

    /// A field that holds a frame of items.
    fn list(&self, index: usize) -> Result<Vec<&'a [u8]>> {
        unframe(self.0[index])
    }

    /// Two fields that are both empty, or an encoding and its signature.
    fn signed(&self, index: usize) -> Option<(&'a [u8], &'a [u8])> {
        (!self.0[index].is_empty()).then_some((self.0[index], self.0[index + 1]))
    }
}

#[derive(Default)]
struct Results(Vec<Vec<u8>>);

#[cfg_attr(not(feature = "messaging"), allow(dead_code))]
impl Results {
    fn bytes(mut self, value: &[u8]) -> Self {
        self.0.push(value.to_vec());
        self
    }

    fn number(self, value: u64) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    fn flag(self, value: bool) -> Self {
        self.bytes(&[u8::from(value)])
    }

    #[cfg(feature = "messaging")]
    fn published(self, value: Option<&Published>) -> Self {
        match value {
            Some(published) => self.bytes(&published.encoded).bytes(&published.signature),
            None => self.bytes(&[]).bytes(&[]),
        }
    }

    fn finish(self) -> Vec<u8> {
        frame(&self.0.iter().map(|part| &part[..]).collect::<Vec<_>>())
    }
}

#[cfg(feature = "messaging")]
fn notice_fields(notice: Notice) -> (u64, Vec<u8>) {
    match notice {
        Notice::Nothing => (0, Vec::new()),
        Notice::SessionDropped => (1, Vec::new()),
        Notice::LinkOffer => (2, Vec::new()),
        Notice::LinkAccept(transcript) => (3, transcript.to_vec()),
        Notice::HistoryKey => (4, Vec::new()),
        Notice::Verified => (5, Vec::new()),
    }
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    frame(&items.iter().map(|item| &item[..]).collect::<Vec<_>>())
}

#[cfg(feature = "messaging")]
fn peers(peers: &[Peer]) -> Vec<u8> {
    list(&peers.iter().map(|peer| frame(&[&peer.account_id, &peer.device_id])).collect::<Vec<_>>())
}

#[cfg(feature = "messaging")]
fn packets(packets: &[(Peer, Vec<u8>)]) -> Vec<u8> {
    list(&packets.iter().map(|(peer, packet)| frame(&[&peer.account_id, &peer.device_id, packet])).collect::<Vec<_>>())
}

#[cfg(feature = "messaging")]
fn actions(actions: &[Action]) -> Vec<u8> {
    list(
        &actions
            .iter()
            .map(|action| match action {
                Action::FetchList(account_id) => frame(&[&[1], account_id]),
                Action::FetchKeys(peer) => frame(&[&[2], &peer.account_id, &peer.device_id]),
                Action::Alert(reason) => frame(&[&[3], reason]),
            })
            .collect::<Vec<_>>(),
    )
}

/// A change of membership: action (1 add, 2 remove, 3 role), account, role.
fn membership_change(change: &membership::Change) -> Vec<u8> {
    let (action, role) = match change {
        membership::Change::Add { role, .. } => (1u8, *role == membership::Role::Administrator),
        membership::Change::Remove { .. } => (2, false),
        membership::Change::Role { role, .. } => (3, *role == membership::Role::Administrator),
    };
    frame(&[&[action], change.account_id(), &[u8::from(role)]])
}

#[cfg(feature = "messaging")]
fn membership_changes(items: Vec<&[u8]>) -> Result<Vec<membership::Change>> {
    items
        .into_iter()
        .map(|item| {
            let a = Arguments::parse(item, 3)?;
            let account_id = a.bytes(1).to_vec();
            let [role] = a.bytes(2) else { return Err(Error::Input) };
            let role = membership::Role::from_byte(*role)?;
            match a.bytes(0) {
                [1] => Ok(membership::Change::Add { account_id, role }),
                [2] if role == membership::Role::Member => Ok(membership::Change::Remove { account_id }),
                [3] => Ok(membership::Change::Role { account_id, role }),
                _ => Err(Error::Input),
            }
        })
        .collect()
}

fn hashes(data: &[u8]) -> Result<Vec<Hash>> {
    if data.len() % 32 != 0 {
        return Err(Error::Input);
    }
    Ok(data.chunks_exact(32).map(|chunk| chunk.try_into().expect("32 bytes")).collect())
}

fn entries(items: Vec<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    items
        .into_iter()
        .map(|item| {
            let parts = unframe(item)?;
            match parts[..] {
                [entry, signed] => Ok((entry.to_vec(), signed.to_vec())),
                _ => Err(Error::Input),
            }
        })
        .collect()
}

/// last event, map root, inclusion path, map value, left, right, ancestors.
fn account_proof(data: &[u8]) -> Result<AccountProof> {
    let fields = Arguments::parse(data, 7)?;
    let mut ancestors = Vec::new();
    for item in fields.list(6)? {
        let parts = Arguments::parse(item, 4)?;
        ancestors.push(Ancestor { key: parts.array(0)?, value: parts.array(1)?, sibling: parts.array(2)?, right: parts.flag(3)? });
    }
    Ok(AccountProof { last_event: fields.array(0)?, map_root: fields.array(1)?, inclusion: hashes(fields.bytes(2))?, map: MapProof { value: fields.array(3)?, left: fields.array(4)?, right: fields.array(5)?, ancestors } })
}

fn roots(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    Ok(unframe(data)?.into_iter().map(<[u8]>::to_vec).collect())
}

fn text(bytes: &[u8]) -> Result<&str> {
    core::str::from_utf8(bytes).map_err(|_| Error::Input)
}

/// The file of a store, as the application names it: an absolute path to a file, with no
/// `.` or `..` step and no NUL. A relative path would depend on the working directory, and a
/// `..` step could leave the directory the application meant.
#[cfg(feature = "messaging")]
fn store_path(bytes: &[u8]) -> Result<&Path> {
    use std::path::Component;
    let text = text(bytes)?;
    let path = Path::new(text);
    // Components drop a `.` inside a path, so the steps are checked as written as well.
    let plain = path.components().all(|component| matches!(component, Component::Prefix(_) | Component::RootDir | Component::Normal(_)))
        && !text.split(['/', '\\']).any(|step| step == "." || step == "..");
    if text.contains('\0') || text.ends_with('/') || !path.is_absolute() || !plain || path.file_name().is_none() {
        return Err(Error::Input);
    }
    Ok(path)
}

/// Every device passes through here. One that would compute AES in software gets no store.
#[cfg(feature = "messaging")]
fn open_store(arguments: &Arguments) -> Result<Store> {
    if !primitives::has_aes_instructions() {
        return Err(Error::Unsupported);
    }
    let path = store_path(arguments.bytes(0))?;
    let key: [u8; 32] = arguments.array(1)?;
    if arguments.bytes(3).len() < 32 {
        return Err(Error::Input);
    }
    Store::open(path, &key, arguments.number(2)?, random::system(arguments.bytes(3)))
}

/// The operations that need no device. `None` for any other operation.
pub fn verify(operation: u16, input: &[u8]) -> Option<Result<Vec<u8>>> {
    let run = || -> Result<Vec<u8>> {
        match operation {
            op::IDENTITY_KEY_ID => {
                let a = Arguments::parse(input, 1)?;
                Ok(Results::default().bytes(&signature::identity_key_id(a.bytes(0))?).finish())
            }
            op::VERIFY_SIGNATURE => {
                let a = Arguments::parse(input, 4)?;
                Ok(Results::default().flag(signature::verify(a.bytes(0), a.bytes(1), a.bytes(2), a.bytes(3))).finish())
            }
            op::VERIFICATION_CODE => {
                let a = Arguments::parse(input, 2)?;
                Ok(Results::default().bytes(verification_code(&a.array(0)?, &a.array(1)?).as_bytes()).finish())
            }
            op::POLICY_ACCEPT => {
                let a = Arguments::parse(input, 4)?;
                let held = u32::try_from(a.number(2)?).map_err(|_| Error::Input)?;
                let policy = policy::accept(a.bytes(0), &roots(a.bytes(1))?, held, a.number(3)?)?;
                Ok(Results::default().bytes(&policy.encode()?).number(u64::from(policy.serial)).number(policy.expires).finish())
            }
            op::CHECKPOINT_VERIFY => {
                let a = Arguments::parse(input, 3)?;
                let verified = checkpoint::verify(a.bytes(0), &Policy::decode(a.bytes(1))?, a.number(2)?)?;
                Ok(Results::default().bytes(verified.origin.as_bytes()).number(verified.size).bytes(&verified.root).finish())
            }
            op::DEVICE_LIST_VERIFY => {
                let a = Arguments::parse(input, 1)?;
                let mut held: Option<DeviceList> = None;
                let mut previous_era_head = [0u8; 64];
                for (entry, signed) in entries(a.list(0)?)? {
                    if held.is_none() {
                        previous_era_head = crate::devices::Entry::decode(&entry)?.previous_era_head;
                    }
                    match &mut held {
                        None => held = Some(DeviceList::start(&entry, &signed, None).or_else(|_| DeviceList::start_first_seen(&entry, &signed))?),
                        Some(list) => list.apply(&entry, &signed)?,
                    }
                }
                let held = held.ok_or(Error::Input)?;
                let members: Vec<Vec<u8>> = held.active.iter().map(|member| frame(&[&member.device_id, &member.identity])).collect();
                Ok(Results::default().number(u64::from(held.era)).number(u64::from(held.seq)).bytes(&held.head).bytes(&held.genesis).bytes(&list(&members)).bytes(&held.account_id).bytes(&previous_era_head).finish())
            }
            op::LOG_HASHES => {
                // account, era, seq, entry hash, first entry hash
                let a = Arguments::parse(input, 5)?;
                let (era, seq) = (small(a.number(1)?)?, small(a.number(2)?)?);
                let tag = transparency::account_tag(a.bytes(0));
                let entry_hash: [u8; 64] = a.array(3)?;
                Ok(Results::default().bytes(&tag).bytes(&transparency::event(&tag, era, seq, &entry_hash)).bytes(&transparency::value(era, seq, &entry_hash, &a.array(4)?)).finish())
            }
            op::LOG_LEAF => {
                let a = Arguments::parse(input, 2)?;
                Ok(Results::default().bytes(&transparency::leaf_hash(&transparency::leaf(&a.array(0)?, &a.array(1)?))).finish())
            }
            op::LOG_TREE_ROOT => {
                let a = Arguments::parse(input, 1)?;
                Ok(Results::default().bytes(&log::tree_root(&hashes(a.bytes(0))?)?).finish())
            }
            op::LOG_INCLUSION_PROOF => {
                let a = Arguments::parse(input, 2)?;
                let index = usize::try_from(a.number(0)?).map_err(|_| Error::Input)?;
                Ok(Results::default().bytes(&log::inclusion_proof(index, &hashes(a.bytes(1))?)?.concat()).finish())
            }
            op::LOG_CONSISTENCY_PROOF => {
                let a = Arguments::parse(input, 2)?;
                let old = usize::try_from(a.number(0)?).map_err(|_| Error::Input)?;
                Ok(Results::default().bytes(&log::consistency_proof(old, &hashes(a.bytes(1))?)?.concat()).finish())
            }
            op::LOG_MAP_ROOT => {
                let a = Arguments::parse(input, 1)?;
                Ok(Results::default().bytes(&log::map_root(&map_entries(a.bytes(0))?)?).finish())
            }
            op::LOG_MAP_PROOF => {
                // entries, key
                let a = Arguments::parse(input, 2)?;
                let proof = log::map_proof(&map_entries(a.bytes(0))?, &a.array(1)?)?;
                let ancestors: Vec<Vec<u8>> = proof.ancestors.iter().map(|ancestor| frame(&[&ancestor.key, &ancestor.value, &ancestor.sibling, &[u8::from(ancestor.right)]])).collect();
                Ok(Results::default().bytes(&proof.value).bytes(&proof.left).bytes(&proof.right).bytes(&list(&ancestors)).finish())
            }
            op::LOG_SIGN_CHECKPOINT => {
                // log identity seeds, origin, size, root, 32 random bytes
                let a = Arguments::parse(input, 5)?;
                let key = identity(a.bytes(0))?;
                let public_key = signature::public_key(&key)?;
                let origin = text(a.bytes(1))?;
                let signed = log::sign_checkpoint(&key, &public_key, &checkpoint::Checkpoint { origin: origin.to_string(), size: a.number(2)?, root: a.array(3)? }, &a.array(4)?)?;
                Ok(Results::default().bytes(signed.as_bytes()).bytes(log::log_vkey(origin, &public_key)?.as_bytes()).bytes(&public_key).finish())
            }
            op::LOG_WITNESS_ANSWER => {
                // origin, size, root, witness name, its keys (list of type and key), answer
                let a = Arguments::parse(input, 6)?;
                let held = checkpoint::Checkpoint { origin: text(a.bytes(0))?.to_string(), size: a.number(1)?, root: a.array(2)? };
                let mut keys = Vec::new();
                for item in a.list(4)? {
                    let parts = Arguments::parse(item, 2)?;
                    keys.push((u8::try_from(parts.number(0)?).map_err(|_| Error::Input)?, parts.bytes(1).to_vec()));
                }
                let taken = log::witness_answer(&held, text(a.bytes(3))?, &keys, text(a.bytes(5))?)?;
                let accepted: Vec<Vec<u8>> = taken.accepted.iter().map(|(signature_type, line)| frame(&[&u64::from(*signature_type).to_be_bytes(), line.as_bytes()])).collect();
                Ok(Results::default().bytes(&list(&accepted)).number(taken.ignored as u64).finish())
            }
            op::ACCOUNT_PROOF_VERIFY => {
                // size, root, account, era, seq, entry hash, first entry hash, proof
                let a = Arguments::parse(input, 8)?;
                let state = AccountState { account_id: a.bytes(2), era: small(a.number(3)?)?, seq: small(a.number(4)?)?, entry_hash: &a.array(5)?, genesis_hash: &a.array(6)? };
                transparency::verify_account(a.number(0)?, &a.array(1)?, &state, &account_proof(a.bytes(7))?)?;
                Ok(Results::default().finish())
            }
            op::ROOT_PUBLIC_KEY => {
                let a = Arguments::parse(input, 1)?;
                Ok(Results::default().bytes(&root::public_key(&root_key(a.bytes(0))?)?).finish())
            }
            op::ROOT_SIGN_POLICY => {
                // root key seeds, policy, 32 random bytes
                let a = Arguments::parse(input, 3)?;
                let key = root_key(a.bytes(0))?;
                // Only a policy that decodes is signed.
                Policy::decode(a.bytes(1))?;
                Ok(Results::default().bytes(&root::sign(&key, &root::public_key(&key)?, policy::PURPOSE, a.bytes(1), &a.array(2)?)?).finish())
            }
            op::POLICY_ENCODE => {
                // serial, issued, expires, write suites, read suites, minimum version, deep step
                // days, log keys, witnesses, quorum, post-quantum quorum, both quorum
                let a = Arguments::parse(input, 12)?;
                let suites = |index: usize| -> Result<Vec<u16>> { a.list(index)?.into_iter().map(|item| u16::try_from(u64::from_be_bytes(item.try_into().map_err(|_| Error::Input)?)).map_err(|_| Error::Input)).collect() };
                let mut log_keys = Vec::new();
                for item in a.list(7)? {
                    let parts = Arguments::parse(item, 4)?;
                    log_keys.push(policy::LogKey { origin: parts.bytes(0).to_vec(), key: parts.bytes(1).to_vec(), not_before: parts.number(2)?, not_after: parts.number(3)? });
                }
                let mut witnesses = Vec::new();
                for item in a.list(8)? {
                    let parts = Arguments::parse(item, 4)?;
                    witnesses.push(policy::Witness { name: parts.bytes(0).to_vec(), operator: byte(parts.number(1)?)?, signature_type: byte(parts.number(2)?)?, key: parts.bytes(3).to_vec() });
                }
                let encoded = Policy {
                    serial: small(a.number(0)?)?,
                    issued: a.number(1)?,
                    expires: a.number(2)?,
                    write_suites: suites(3)?,
                    read_suites: suites(4)?,
                    min_protocol_version: byte(a.number(5)?)?,
                    deep_step_days: u16::try_from(a.number(6)?).map_err(|_| Error::Input)?,
                    log_keys,
                    witnesses,
                    witness_quorum: byte(a.number(9)?)?,
                    witness_quorum_pq: byte(a.number(10)?)?,
                    witness_quorum_both: byte(a.number(11)?)?,
                }
                .encode()?;
                Ok(Results::default().bytes(&encoded).finish())
            }
            op::POLICY_ASSEMBLE => {
                // policy, signatures (list of root index and signature)
                let a = Arguments::parse(input, 2)?;
                let mut signatures = Vec::new();
                for item in a.list(1)? {
                    let parts = Arguments::parse(item, 2)?;
                    signatures.push((byte(parts.number(0)?)?, parts.bytes(1).to_vec()));
                }
                Ok(Results::default().bytes(&policy::Signed { policy: a.bytes(0).to_vec(), signatures }.encode()?).finish())
            }
            op::LOG_NODE_HASH => {
                // left, right -> hash of the inner node of the log tree
                let a = Arguments::parse(input, 2)?;
                Ok(Results::default().bytes(&transparency::node_hash(&a.array(0)?, &a.array(1)?)).finish())
            }
            op::LOG_MAP_NODE => {
                // key, value, left, right -> hash of the map node, priority of the key. An
                // absent child is an empty field.
                let a = Arguments::parse(input, 4)?;
                let child = |index: usize| -> Result<Hash> { if a.bytes(index).is_empty() { Ok(transparency::map_empty()) } else { a.array(index) } };
                let key: Hash = a.array(0)?;
                Ok(Results::default().bytes(&transparency::map_node(&key, &a.array(1)?, &child(2)?, &child(3)?)).bytes(&transparency::map_priority(&key)).finish())
            }
            op::PUBLISHED_KEY_VERIFY => {
                // kind (1 setup key, 2 receive key), identity key, key, signature
                let a = Arguments::parse(input, 4)?;
                let (owner, id, signed) = match a.number(0)? {
                    1 => {
                        let key = crate::keys::SetupKey::decode(a.bytes(2))?;
                        let signed = key.verify(a.bytes(1), a.bytes(3));
                        (key.owner.clone(), key.id()?, signed)
                    }
                    2 => {
                        let key = crate::keys::ReceiveKey::decode(a.bytes(2))?;
                        let signed = key.verify(a.bytes(1), a.bytes(3));
                        (key.owner.clone(), key.id()?, signed)
                    }
                    _ => return Err(Error::Input),
                };
                if !signed {
                    return Err(Error::Rejected);
                }
                Ok(Results::default().bytes(&owner.account_id).bytes(&owner.device_id).number(u64::from(owner.serial)).number(owner.not_before).number(owner.not_after).bytes(&id).finish())
            }
            #[cfg(feature = "frodo")]
            op::OBJECT_INSPECT => {
                let a = Arguments::parse(input, 1)?;
                let seen = crate::message::inspect(a.bytes(0))?;
                Ok(Results::default().bytes(&seen.conversation_id).bytes(&seen.message_id).bytes(&seen.account_id).bytes(&seen.device_id).number(u64::from(seen.retention)).bytes(&seen.content_hash).finish())
            }
            op::MEMBERSHIP_INSPECT => {
                // entry, signature: what a service checks before appending an entry (section
                // 8.5). The signature is not verified here; members verify it.
                let a = Arguments::parse(input, 2)?;
                let entry = membership::Entry::decode(a.bytes(0))?;
                if a.bytes(1).len() != signature::SIGNATURE {
                    return Err(Error::Input);
                }
                Ok(Results::default()
                    .bytes(&entry.conversation_id)
                    .number(u64::from(entry.seq))
                    .bytes(&entry.previous)
                    .bytes(&entry.signer_account_id)
                    .bytes(&entry.signer_device_id)
                    .number(entry.time)
                    .bytes(&membership::entry_hash(a.bytes(0), a.bytes(1)))
                    .bytes(&list(&entry.changes.iter().map(membership_change).collect::<Vec<_>>()))
                    .finish())
            }
            op::IDENTITY_PUBLIC_KEY => {
                let a = Arguments::parse(input, 1)?;
                Ok(Results::default().bytes(&signature::public_key(&identity(a.bytes(0))?)?).finish())
            }
            op::SIGN => {
                // identity seeds, purpose, message, 32 random bytes
                let a = Arguments::parse(input, 4)?;
                let key = identity(a.bytes(0))?;
                let public_key = signature::public_key(&key)?;
                Ok(Results::default().bytes(&signature::sign(&key, &public_key, a.bytes(1), a.bytes(2), &a.array(3)?)?).finish())
            }
            #[cfg(feature = "frodo")]
            op::SETUP_KEY_CREATE => {
                // identity seeds, private part, account, device, serial, valid from, valid
                // until, 32 random bytes
                let a = Arguments::parse(input, 8)?;
                let key = identity(a.bytes(0))?;
                let public_key = signature::public_key(&key)?;
                let owner = Owner { account_id: a.bytes(2).to_vec(), device_id: a.array(3)?, serial: u32::try_from(a.number(4)?).map_err(|_| Error::Input)?, not_before: a.number(5)?, not_after: a.number(6)? };
                let published = setup_private_key(a.bytes(1))?.public(owner)?;
                Ok(Results::default().bytes(&published.encode()?).bytes(&published.sign(&key, &public_key, &a.array(7)?)?).finish())
            }
            #[cfg(feature = "frodo")]
            op::ENVELOPE_SEAL => {
                // identity seeds, recipient identity key, recipient key and its signature,
                // context, payload, time, 204 random bytes
                let a = Arguments::parse(input, 8)?;
                let key = identity(a.bytes(0))?;
                let public_key = signature::public_key(&key)?;
                let recipient_key = SetupKey::decode(a.bytes(2))?;
                let recipient = envelope::Recipient { identity_public_key: a.bytes(1), key: &recipient_key, key_signature: a.bytes(3) };
                let mut random = crate::encoding::Reader::new(a.bytes(7));
                let randomness = Randomness { ephemeral: Zeroizing::new(random.array()?), ml_kem: Zeroizing::new(random.array()?), frodo: Zeroizing::new(random.array()?), nonce: random.array()?, signature: Zeroizing::new(random.array()?) };
                random.finish()?;
                Ok(Results::default().bytes(&envelope::seal(&key, &public_key, &recipient, a.bytes(4), a.bytes(5), a.number(6)?, &randomness)?).finish())
            }
            #[cfg(feature = "frodo")]
            op::ENVELOPE_SENDER | op::ENVELOPE_OPEN => {
                // own identity key, own key, its private part, context, envelope, time, and
                // for opening the identity key of the sender
                let opening = operation == op::ENVELOPE_OPEN;
                let a = Arguments::parse(input, if opening { 7 } else { 6 })?;
                let opened = envelope::open(a.bytes(4), a.bytes(0), &SetupKey::decode(a.bytes(1))?, &setup_private_key(a.bytes(2))?, a.bytes(3), a.number(5)?)?;
                let out = Results::default().bytes(&opened.sender_identity_key_id).bytes(&opened.transcript);
                if opening {
                    let payload = opened.verify(a.bytes(6))?;
                    Ok(out.bytes(&payload).finish())
                } else {
                    Ok(out.finish())
                }
            }
            _ => Err(Error::Input),
        }
    };
    matches!(operation, 1..=99).then(run)
}

#[cfg(feature = "messaging")]
/// Runs one operation. An error leaves the session as it was.
pub fn call(session: &mut Session, operation: u16, input: &[u8]) -> Result<Vec<u8>> {
    if let Some(result) = verify(operation, input) {
        return result;
    }
    match operation {
        op::CREATE => {
            // path, storage key, known generation, device secret, account, time, era,
            // head of the previous era
            let a = Arguments::parse(input, 8)?;
            let store = open_store(&a)?;
            let era = u32::try_from(a.number(6)?).map_err(|_| Error::Input)?;
            let (mut client, entry, maintenance) = Client::create(store, a.bytes(4), random::system(a.bytes(3)), a.number(5)?, era, a.array(7)?)?;
            let result = Results::default().bytes(&client.peer().device_id).bytes(&entry.encoded).bytes(&entry.signature).published(maintenance.setup_key.as_ref()).published(maintenance.receive_key.as_ref()).number(client.device().generation());
            session.client = Some(client);
            return Ok(result.finish());
        }
        op::JOIN => {
            // path, storage key, known generation, device secret, account, time
            let a = Arguments::parse(input, 6)?;
            let store = open_store(&a)?;
            let (mut client, identity, maintenance) = Client::join(store, a.bytes(4), random::system(a.bytes(3)), a.number(5)?)?;
            let result = Results::default().bytes(&client.peer().device_id).bytes(&identity).published(maintenance.setup_key.as_ref()).published(maintenance.receive_key.as_ref()).number(client.device().generation());
            session.client = Some(client);
            return Ok(result.finish());
        }
        op::OPEN => {
            // path, storage key, known generation, device secret, account, device
            let a = Arguments::parse(input, 6)?;
            let store = open_store(&a)?;
            let mut client = Client::open(store, a.bytes(4), &a.array(5)?, random::system(a.bytes(3)))?;
            let result = Results::default().flag(client.device().restored()).number(client.device().generation());
            session.client = Some(client);
            return Ok(result.finish());
        }
        op::CLOSE => {
            Arguments::parse(input, 0)?;
            session.client = None;
            return Ok(Vec::new());
        }
        op::FILE_ENCRYPT => {
            // data, file identifier, salt, file key
            let a = Arguments::parse(input, 4)?;
            let header = files::header(&a.array(1)?, &a.array(2)?);
            let encrypted = files::encrypt(&a.array(3)?, &header, a.bytes(0))?;
            return Ok(Results::default().bytes(&header).bytes(&encrypted.commitment).bytes(&list(&encrypted.chunks)).bytes(&encrypted.chunk_list).bytes(&encrypted.file_hash).finish());
        }
        op::FILE_DECRYPT => {
            // file key, header, commitment, chunks, chunk list, expected file hash
            let a = Arguments::parse(input, 6)?;
            let chunks: Vec<Vec<u8>> = a.list(3)?.into_iter().map(<[u8]>::to_vec).collect();
            let data = files::decrypt(&a.array(0)?, &a.array(1)?, a.bytes(2), &chunks, a.bytes(4), a.bytes(5))?;
            return Ok(Results::default().bytes(&data).finish());
        }
        _ => {}
    }

    let client = session.client.as_mut().ok_or(Error::State)?;
    let out = Results::default();
    let out = match operation {
        op::STATE => {
            Arguments::parse(input, 0)?;
            let peer = client.peer();
            let identity = client.identity_public_key()?;
            out.number(client.device().generation()).flag(client.device().restored()).bytes(&peer.account_id).bytes(&peer.device_id).bytes(&identity).number(client.checkpoint()?.map_or(0, |checkpoint| checkpoint.size))
        }
        op::MAINTENANCE => {
            let a = Arguments::parse(input, 2)?;
            let due = client.maintenance(a.number(0)?, a.flag(1)?)?;
            out.published(due.receive_key.as_ref()).published(due.setup_key.as_ref()).flag(due.rotate_history).flag(due.policy_expired).number(client.device().generation())
        }
        op::ACCEPT_POLICY => {
            let a = Arguments::parse(input, 3)?;
            out.number(client.accept_policy(a.bytes(0), &roots(a.bytes(1))?, a.number(2)?)?)
        }
        op::ACCEPT_CHECKPOINT => {
            let a = Arguments::parse(input, 3)?;
            out.number(client.accept_checkpoint(a.bytes(0), &hashes(a.bytes(1))?, a.number(2)?)?)
        }
        op::ACCEPT_LIST => {
            // account, entries, proof or empty
            let a = Arguments::parse(input, 3)?;
            let proof = if a.bytes(2).is_empty() { None } else { Some(account_proof(a.bytes(2))?) };
            let change = client.accept_list(a.bytes(0), &entries(a.list(1)?)?, proof.as_ref())?;
            out.flag(change.new_era).bytes(&change.added.concat()).bytes(&change.removed.concat()).number(client.device().generation())
        }
        op::ACCEPT_KEYS => {
            // account, device, setup key and signature, receive key and signature, time
            let a = Arguments::parse(input, 7)?;
            out.number(client.accept_keys(&a.peer(0)?, a.signed(2), a.signed(4), a.number(6)?)?)
        }
        op::MEMBERSHIP_SIGN => {
            // conversation, changes, time
            let a = Arguments::parse(input, 3)?;
            let published = client.sign_membership(a.bytes(0), membership_changes(a.list(1)?)?, a.number(2)?)?;
            out.bytes(&published.encoded).bytes(&published.signature)
        }
        op::MEMBERSHIP_ACCEPT => {
            // conversation, entries, time
            let a = Arguments::parse(input, 3)?;
            let (seq, fetch) = client.accept_membership(a.bytes(0), &entries(a.list(1)?)?, a.number(2)?)?;
            out.flag(seq.is_some()).number(u64::from(seq.unwrap_or(0))).bytes(&actions(&fetch)).number(client.device().generation())
        }
        op::MEMBERSHIP => {
            let a = Arguments::parse(input, 1)?;
            match client.membership(a.bytes(0))? {
                Some(held) => {
                    let members = list(&held.members.iter().map(|(account_id, role)| frame(&[account_id, &[u8::from(*role == membership::Role::Administrator)]])).collect::<Vec<_>>());
                    out.flag(true).number(u64::from(held.seq)).bytes(&held.head()).flag(held.forked).bytes(&members).bytes(&list(&held.former))
                }
                None => out.flag(false).number(0).bytes(&[]).flag(false).bytes(&[]).bytes(&[]),
            }
        }
        op::MEMBERSHIP_OBSERVE => {
            // conversation, seq, first 16 bytes of the entry hash
            let a = Arguments::parse(input, 3)?;
            let seq = u32::try_from(a.number(1)?).map_err(|_| Error::Input)?;
            let observation = client.observe_membership(a.bytes(0), seq, a.bytes(2))?;
            out.number(match observation {
                membership::Observation::Same => 0,
                membership::Observation::Behind => 1,
                membership::Observation::Fork => 2,
            })
        }
        op::MEMBERSHIP_FORGET => {
            let a = Arguments::parse(input, 1)?;
            out.number(client.forget_membership(a.bytes(0))?)
        }
        op::RECIPIENTS => {
            let a = Arguments::parse(input, 1)?;
            let accounts: Vec<Vec<u8>> = a.list(0)?.into_iter().map(<[u8]>::to_vec).collect();
            out.bytes(&peers(&client.recipients(&accounts)?))
        }
        op::PREPARE_SESSION => {
            let a = Arguments::parse(input, 3)?;
            let transcript = client.prepare_session(&a.peer(0)?, b"", a.number(2)?)?;
            out.bytes(&transcript).number(client.device().generation())
        }
        op::SEND => {
            // conversation, accounts, retention, content type, sent at, body, time
            let a = Arguments::parse(input, 7)?;
            let accounts: Vec<Vec<u8>> = a.list(1)?.into_iter().map(<[u8]>::to_vec).collect();
            let retention = u8::try_from(a.number(2)?).map_err(|_| Error::Input)?;
            let content = Content { content_type: u16::try_from(a.number(3)?).map_err(|_| Error::Input)?, sent_at: a.number(4)?, body: a.bytes(5).to_vec() };
            let sent = client.send(a.bytes(0), &accounts, retention, &content, a.number(6)?)?;
            let message_id = crate::message::message_id_of(&sent.object.bytes)?;
            out.bytes(&sent.object.bytes).bytes(&sent.object.content_hash).bytes(&message_id).bytes(&packets(&sent.packets)).bytes(&peers(&sent.missing)).bytes(&sent.capsule.map(|capsule| capsule.to_vec()).unwrap_or_default()).number(sent.generation)
        }
        op::SEND_REMAINING => {
            // conversation, message, devices
            let a = Arguments::parse(input, 3)?;
            let mut recipients = Vec::new();
            for item in a.list(2)? {
                recipients.push(Arguments::parse(item, 2)?.peer(0)?);
            }
            let (built, generation) = client.send_remaining(a.bytes(0), &a.array(1)?, &recipients)?;
            out.bytes(&packets(&built)).number(generation)
        }
        op::ACCEPTED => {
            let a = Arguments::parse(input, 3)?;
            let epoch = u32::try_from(a.number(2)?).map_err(|_| Error::Input)?;
            out.number(client.device().accepted(&a.peer(0)?, epoch)?)
        }
        op::RECEIVE => {
            // account, device, conversation, message, content hash, packet, known account,
            // time
            let a = Arguments::parse(input, 8)?;
            let from = a.peer(0)?;
            let delivery = Delivery { from: &from, conversation_id: a.bytes(2), message_id: &a.array(3)?, content_hash: &a.array(4)?, packet: a.bytes(5) };
            let inbound = client.receive(&delivery, a.flag(6)?, a.number(7)?)?;
            out.number(u64::from(inbound.incoming.content_key.retention)).bytes(&inbound.incoming.capsule.map(|capsule| capsule.to_vec()).unwrap_or_default()).flag(inbound.incoming.new).number(inbound.incoming.generation).bytes(&actions(&inbound.actions))
        }
        op::RECEIVE_DETACHED => {
            let a = Arguments::parse(input, 4)?;
            let (notice, raised) = client.receive_detached(&a.peer(0)?, a.bytes(2), a.number(3)?)?;
            let (code, extra) = notice_fields(notice);
            out.number(code).bytes(&extra).bytes(&actions(&raised)).number(client.device().generation())
        }
        op::RETRY_DETACHED => {
            // account, device, first eight bytes of the session, time
            let a = Arguments::parse(input, 4)?;
            let processed = client.retry_detached(&a.peer(0)?, a.bytes(2), a.number(3)?)?;
            let items: Vec<Vec<u8>> = processed
                .into_iter()
                .map(|(notice, raised)| {
                    let (code, extra) = notice_fields(notice);
                    frame(&[&code.to_be_bytes(), &extra, &actions(&raised)])
                })
                .collect();
            out.bytes(&list(&items)).number(client.device().generation())
        }
        op::RETRY => {
            let a = Arguments::parse(input, 4)?;
            let opened = client.retry(&a.peer(0)?, a.bytes(2), a.number(3)?)?;
            let items: Vec<Vec<u8>> = opened.iter().map(|(conversation, message_id, incoming)| frame(&[conversation, message_id, &incoming.content_key.content_hash, &[incoming.content_key.retention], &incoming.capsule.map(|capsule| capsule.to_vec()).unwrap_or_default()])).collect();
            out.bytes(&list(&items)).number(client.device().generation())
        }
        op::READ => {
            // object, conversation, message, account, device
            let a = Arguments::parse(input, 5)?;
            let content = client.device().read(a.bytes(0), a.bytes(1), &a.array(2)?, &a.peer(3)?)?;
            out.number(u64::from(content.content_type)).number(content.sent_at).bytes(&content.body)
        }
        op::READ_HISTORY => {
            // object, capsule, conversation, message, account, device
            let a = Arguments::parse(input, 6)?;
            let content = client.device().read_history(a.bytes(0), &a.array(1)?, a.bytes(2), &a.array(3)?, &a.peer(4)?)?;
            out.number(u64::from(content.content_type)).number(content.sent_at).bytes(&content.body)
        }
        op::LATE_CAPSULE => {
            let a = Arguments::parse(input, 4)?;
            let capsule = client.device().late_capsule(a.bytes(0), &a.array(1)?, &a.peer(2)?)?;
            out.bytes(&capsule.map(|capsule| capsule.to_vec()).unwrap_or_default()).number(client.device().generation())
        }
        op::FORGET => {
            let a = Arguments::parse(input, 4)?;
            out.number(client.device().forget(a.bytes(0), &a.array(1)?, &a.peer(2)?)?)
        }
        op::RECEIVE_DELETED => {
            // account, device, content hash, packet, known account, time
            let a = Arguments::parse(input, 6)?;
            let (generation, raised) = client.receive_deleted(&a.peer(0)?, &a.array(2)?, a.bytes(3), a.flag(4)?, a.number(5)?)?;
            out.number(generation).bytes(&actions(&raised))
        }
        op::WAITING_SESSIONS => {
            // account, device, time
            let a = Arguments::parse(input, 3)?;
            let sids: Vec<Vec<u8>> = client.waiting_sessions(&a.peer(0)?, a.number(2)?)?.iter().map(|sid| sid.to_vec()).collect();
            out.bytes(&list(&sids))
        }
        op::LINK_CODE => {
            let a = Arguments::parse(input, 1)?;
            let code = client.link_code(a.number(0)?)?;
            out.bytes(&code).number(client.device().generation())
        }
        op::LINK_OFFER => {
            // scanned code, identity key, setup key and signature of the new device, time
            let a = Arguments::parse(input, 5)?;
            let now = a.number(4)?;
            let code = LinkCode::decode(a.bytes(0), now)?;
            let (packet, transcript) = client.link_offer(&code, a.bytes(1), (a.bytes(2), a.bytes(3)), now)?;
            out.bytes(&code.account_id).bytes(&code.device_id).bytes(&packet).bytes(&transcript).number(client.device().generation())
        }
        op::LINK_ACCEPT => {
            // account, device, offer, entries, setup key and signature of the offering
            // device, time
            let a = Arguments::parse(input, 7)?;
            let (packet, digits) = client.link_accept(&a.peer(0)?, a.bytes(2), &entries(a.list(3)?)?, (a.bytes(4), a.bytes(5)), a.number(6)?)?;
            out.bytes(&packet).number(u64::from(digits)).number(client.device().generation())
        }
        op::LINK_DIGITS => {
            // account, device, answer, scanned code, identity key, transcript of the offer,
            // time
            let a = Arguments::parse(input, 7)?;
            let now = a.number(6)?;
            let code = LinkCode::decode(a.bytes(3), now)?;
            let digits = client.link_digits(&a.peer(0)?, a.bytes(2), &code, a.bytes(4), &a.array(5)?, now)?;
            out.number(u64::from(digits)).number(client.device().generation())
        }
        op::LINK_FINISH => {
            let a = Arguments::parse(input, 4)?;
            let (entry, sent) = client.link_finish(&a.peer(0)?, a.bytes(2), a.number(3)?)?;
            out.bytes(&entry.encoded).bytes(&entry.signature).bytes(&list(&sent)).number(client.device().generation())
        }
        op::REMOVE_DEVICE => {
            let a = Arguments::parse(input, 2)?;
            let entry = client.remove_device(a.array(0)?, a.number(1)?)?;
            out.bytes(&entry.encoded).bytes(&entry.signature).number(client.device().generation())
        }
        op::ROTATE_HISTORY => {
            Arguments::parse(input, 0)?;
            let rotation = client.rotate_history()?;
            out.bytes(&packets(&rotation.packets)).number(u64::from(rotation.new_epoch)).bytes(&rotation.check).bytes(&rotation.link).number(client.device().generation())
        }
        op::CONFIRM_HISTORY => {
            let a = Arguments::parse(input, 3)?;
            let epoch = u32::try_from(a.number(0)?).map_err(|_| Error::Input)?;
            out.number(client.confirm_history(epoch, &a.array(1)?, a.number(2)?)?)
        }
        op::VERIFICATION => {
            // account of the contact
            let a = Arguments::parse(input, 1)?;
            out.bytes(&client.verification_code(a.bytes(0))?).bytes(client.verification_digits(a.bytes(0))?.as_bytes()).number(client.keys_since(a.bytes(0))?)
        }
        op::VERIFY_SCANNED => {
            let a = Arguments::parse(input, 1)?;
            let (account_id, sent) = client.verify_scanned(a.bytes(0))?;
            out.bytes(&account_id).bytes(&packets(&sent)).number(client.device().generation())
        }
        op::SET_VERIFIED => {
            let a = Arguments::parse(input, 2)?;
            let sent = client.set_verified(a.bytes(0), a.flag(1)?)?;
            out.bytes(&packets(&sent)).number(client.device().generation())
        }
        op::IS_VERIFIED => {
            let a = Arguments::parse(input, 1)?;
            out.flag(client.is_verified(a.bytes(0))?)
        }
        op::EXPORT_VERIFIED => {
            Arguments::parse(input, 0)?;
            out.bytes(&client.export_verified()?)
        }
        op::IMPORT_VERIFIED => {
            let a = Arguments::parse(input, 1)?;
            out.number(client.import_verified(a.bytes(0))?)
        }
        op::EMPTY_ACCOUNT => {
            Arguments::parse(input, 0)?;
            let rotation = client.empty_account()?;
            out.bytes(&packets(&rotation.packets)).number(u64::from(rotation.new_epoch)).bytes(&rotation.check).number(client.device().generation())
        }
        op::ACCOUNT_EMPTIED => {
            let a = Arguments::parse(input, 3)?;
            let epoch = u32::try_from(a.number(0)?).map_err(|_| Error::Input)?;
            out.number(client.account_emptied(epoch, &a.array(1)?, a.number(2)?)?)
        }
        op::PROVE_DEVICE => {
            // challenge -> signature, identity key
            let a = Arguments::parse(input, 1)?;
            let (signed, public_key) = client.prove_device(a.bytes(0))?;
            out.bytes(&signed).bytes(&public_key)
        }
        op::ALERTED => {
            Arguments::parse(input, 0)?;
            out.bytes(&client.alerted()?.unwrap_or_default())
        }
        op::CLEAR_ALERT => {
            Arguments::parse(input, 0)?;
            out.number(client.clear_alert()?)
        }
        op::RECOVER_FROM_RESTORE => {
            Arguments::parse(input, 0)?;
            let dropped = client.recover_from_restore()?;
            out.bytes(&peers(&dropped)).number(client.device().generation())
        }
        op::CHECK_OWN_ACCOUNT => {
            let a = Arguments::parse(input, 1)?;
            client.check_own_account(&account_proof(a.bytes(0))?)?;
            out
        }
        op::ASK_FOR_SESSION => {
            let a = Arguments::parse(input, 4)?;
            let packet = client.ask_for_session(&a.peer(0)?, a.array(2)?, a.number(3)?)?;
            out.bytes(&packet.unwrap_or_default()).number(client.device().generation())
        }
        _ => return Err(Error::Input),
    };
    Ok(out.finish())
}
