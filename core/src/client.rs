//! A client: a device together with what it knows about accounts, keys and policy.
//!
//! This is the layer an application drives. It decides whom to send to from device lists it
//! has verified, creates sessions with keys it has accepted, tells its peers which lists it
//! sees and checks what they tell it, and applies the policy. The network stays outside: the
//! caller fetches and delivers bytes.

use zeroize::Zeroizing;

use crate::checkpoint::{self, Checkpoint};
use crate::device::{Delivery, Device, Incoming, Outgoing, Peer};
use crate::devices::{entry_hash, Action as EntryAction, DeviceList, Entry};
use crate::encoding::{vec, Reader};
use crate::history::Keyring;
use crate::keys::{Owner, ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey, DEVICE_ID, RECEIVE_KEY_LIFETIME, SETUP_KEY_LIFETIME};
use crate::membership::{self, Accepted, Change, Membership, Observation, Signer, Signers};
use crate::message::Content;
use crate::linking::{self, Control, Mark};
use crate::packet::{Packet, State, PAYLOAD_CONTROL, PAYLOAD_HISTORY_KEY, PAYLOAD_NONE};
use crate::policy::{self, Policy};
use crate::receiving::PrivateKeys;
use crate::setup::{self, Claims, Own, Randomness};
use crate::store::{Batch, Random, Store};
use crate::transparency::{self, AccountProof, AccountState, Hash};
use crate::{signature, Error, Result, SUITE};

/// Purpose of the signature a device gives a service to show that it holds its identity key.
pub const SERVICE_PROOF_PURPOSE: &[u8] = b"service proof";
const IDENTITY: u8 = 32;
const OWN_SETUP: u8 = 33;
const OWN_RECEIVE: u8 = 34;
const DIRECTORY: u8 = 35;
const PEER_KEYS: u8 = 36;
const POLICY: u8 = 37;
const CHECKPOINT: u8 = 38;
const STATE_SENT: u8 = 39;
const ALERT: u8 = 40;
const UNKNOWN_SETUPS: u8 = 41;
const IGNORED: u8 = 42;
const DEEP_STEP: u8 = 43;
const LINKED: u8 = 44;
const ASKED: u8 = 45;
const HISTORY_ROTATED: u8 = 46;
const PENDING_LINK: u8 = 47;
const VERIFIED: u8 = 49;
const OBSERVED_LIST: u8 = 50;
const LAST_REMOVAL: u8 = 51;
const MEMBERSHIP: u8 = 52;

/// First byte of the code two users scan to verify each other. Other codes of the
/// application start differently, so that one cannot be taken for another.
pub const VERIFICATION_CODE_TYPE: u8 = 2;

const DAY: u64 = 24 * 60 * 60 * 1000;
const HOUR: u64 = 60 * 60 * 1000;
pub const RECEIVE_KEY_RENEWAL: u64 = 7 * DAY;
pub const SETUP_KEY_RENEWAL: u64 = 30 * DAY;
pub const HISTORY_ROTATION: u64 = 7 * DAY;
pub const UNKNOWN_SETUPS_PER_HOUR: usize = 20;
/// Suites this build writes with. Nothing received can add to them.
pub const FLOOR: &[u16] = &[SUITE];
/// Version of the protocol this build speaks. A policy that requires a later one stops it
/// from writing until it is updated.
pub const PROTOCOL_VERSION: u8 = 1;
/// Verified contacts carried by one packet.
const MARKS_PER_PACKET: usize = 200;

/// Something signed by this device, ready to give to the service.
#[derive(Debug, Clone)]
pub struct Published {
    pub encoded: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What the caller should do after a packet was processed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Fetch the entries of this account's device list that this device does not have.
    FetchList(Vec<u8>),
    /// Fetch the published keys of this device again.
    FetchKeys(Peer),
    /// Someone is shown a device list that differs from the one this device holds. Sending
    /// stops until the user has resolved it.
    Alert(Vec<u8>),
}

/// What a packet that belongs to no message brought.
#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    /// Only a step or a state section.
    Nothing,
    /// The peer cannot use the session; it has been dropped and a new one is needed.
    SessionDropped,
    /// An active device offers to add this one. Show the digits with `link_digits`.
    LinkOffer,
    /// The new device accepted the offer whose setup had this transcript.
    LinkAccept([u8; 64]),
    /// A history key arrived. It takes effect when the service confirms the rotation, or at
    /// once for a device that has just been added.
    HistoryKey,
    /// Another device of this account sent which contacts the user has verified.
    Verified,
}

/// A rotation of the history key, ready to send (section 10.3).
pub struct HistoryRotation {
    /// One packet for each other device of the account.
    pub packets: Vec<(Peer, Vec<u8>)>,
    pub new_epoch: u32,
    pub check: [u8; 32],
    pub link: Vec<u8>,
}

pub struct Inbound {
    pub incoming: Incoming,
    pub actions: Vec<Action>,
}

/// What changed when a device list was accepted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ListChange {
    /// The account started from zero: its keys changed.
    pub new_era: bool,
    pub added: Vec<[u8; DEVICE_ID]>,
    pub removed: Vec<[u8; DEVICE_ID]>,
}

/// What is due (section 5 and section 10.3).
#[derive(Default)]
pub struct Maintenance {
    pub receive_key: Option<Published>,
    pub setup_key: Option<Published>,
    pub rotate_history: bool,
    /// The policy has expired; a current one must be fetched.
    pub policy_expired: bool,
}

pub struct Client {
    device: Device,
}

/// The private keys of this device, read from the store.
struct OwnKeys {
    setup: Vec<(SetupKey, SetupPrivateKey)>,
    receive: Vec<(ReceiveKey, ReceivePrivateKey)>,
}

impl PrivateKeys for OwnKeys {
    fn receive_key(&self, id: &[u8; 32]) -> Option<(&ReceiveKey, &ReceivePrivateKey)> {
        self.receive.iter().find(|(key, _)| key.id().is_ok_and(|other| &other == id)).map(|(key, private)| (key, private))
    }

    fn setup_key(&self, id: &[u8; 32]) -> Option<(&SetupKey, &SetupPrivateKey)> {
        self.setup.iter().find(|(key, _)| key.id().is_ok_and(|other| &other == id)).map(|(key, private)| (key, private))
    }
}

/// A device list with how far the transparency log has confirmed it.
/// The signers of membership entries, from the device lists this device has verified.
struct ListedSigners<'a> {
    client: &'a Client,
}

impl Signers for ListedSigners<'_> {
    fn signer(&self, entry: &membership::Entry) -> Result<Signer> {
        let Some(listed) = self.client.listed(&entry.signer_account_id)? else {
            return Ok(Signer::Fetch);
        };
        let list = &listed.list;
        if entry.signer_era > list.era || (entry.signer_era == list.era && entry.signer_seq > list.seq) {
            return Ok(Signer::Fetch);
        }
        if entry.signer_era < list.era {
            return Ok(Signer::Retired);
        }
        if list.heads[entry.signer_seq as usize][..membership::SHORT_HEAD] != entry.signer_head {
            return Err(Error::Rejected);
        }
        match list.member(&entry.signer_device_id) {
            // Active now and already at that position, with the transparency checks of
            // section 12.4 for the entry that added it.
            Some(member) if member.added_seq <= entry.signer_seq => {
                if listed.proved.is_some_and(|seq| member.added_seq <= seq) {
                    Ok(Signer::Active(member.identity.clone()))
                } else {
                    Ok(Signer::Fetch)
                }
            }
            Some(_) => Err(Error::Rejected),
            None if list.removed.contains(&entry.signer_device_id) => Ok(Signer::Retired),
            None => Err(Error::Rejected),
        }
    }
}

struct Listed {
    list: DeviceList,
    /// Highest sequence number covered by a transparency proof, if any.
    proved: Option<u32>,
}

impl Listed {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.proved.unwrap_or(u32::MAX).to_be_bytes().to_vec();
        out.extend_from_slice(&self.list.encode());
        out
    }

    fn decode(record: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(record);
        let proved = reader.u32()?;
        let list = DeviceList::decode(reader.bytes(reader.remaining())?)?;
        Ok(Self { list, proved: (proved != u32::MAX).then_some(proved) })
    }
}

fn head16(head: &[u8; 64]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&head[..16]);
    out
}

fn head32(head: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&head[..32]);
    out
}

fn observed_list(device: &Device, account_id: &[u8]) -> Result<Option<(u32, u32, Vec<u8>)>> {
    let Some(record) = device.record(OBSERVED_LIST, account_id)? else { return Ok(None) };
    let mut reader = Reader::new(&record);
    Ok(Some((reader.u32()?, reader.u32()?, reader.bytes(reader.remaining())?.to_vec())))
}

fn stage_observation(device: &Device, batch: &mut Batch, account_id: &[u8], era: u32, seq: u32, head: &[u8], actions: &mut Vec<Action>) -> Result<()> {
    let listed = device.record(DIRECTORY, account_id)?.map(|record| Listed::decode(&record)).transpose()?;
    if listed.as_ref().is_none_or(|held| (era, seq) > (held.list.era, held.list.seq)) {
        let prior = observed_list(device, account_id)?;
        if prior.as_ref().is_none_or(|(e, s, known)| (era, seq) > (*e, *s) ||
            ((era, seq) == (*e, *s) && head.len() > known.len() && head.starts_with(known))) {
            batch.put(OBSERVED_LIST, account_id, &[&era.to_be_bytes()[..], &seq.to_be_bytes(), head].concat());
        } else if let Some((e, s, known)) = prior {
            if (e, s) == (era, seq) && !known.starts_with(head) && !head.starts_with(&known) {
                batch.put(ALERT, b"", b"device list fork");
                actions.push(Action::Alert(b"device list fork".to_vec()));
            }
        }
        actions.push(Action::FetchList(account_id.to_vec()));
    } else if listed.as_ref().is_some_and(|held| era == held.list.era && !held.list.heads[seq as usize].starts_with(head)) {
        let reason = [&b"device list differs for "[..], account_id].concat();
        batch.put(ALERT, b"", &reason);
        actions.push(Action::Alert(reason));
    }
    Ok(())
}

/// Commit authenticated list information together with the receiver advance. A
/// restart can then resume proof fetching even after the packet was consumed.
pub(crate) fn stage_packet_state(device: &Device, batch: &mut Batch, from: &Peer, state: Option<&State>) -> Result<()> {
    let Some(state) = state else { return Ok(()) };
    let mut views = [
        (device.account_id(), state.recipient_era, state.recipient_seq, &state.recipient_head),
        (from.account_id.as_slice(), state.sender_era, state.sender_seq, &state.sender_head),
    ];
    views.sort_by_key(|(_, era, seq, _)| (*era, *seq));
    if views[0].0 == views[1].0 && views[0].1 == views[1].1 && views[0].2 == views[1].2 && views[0].3 != views[1].3 {
        batch.put(ALERT, b"", b"device list fork");
    }
    for (account, era, seq, head) in views {
        stage_observation(device, batch, account, era, seq, head, &mut Vec::new())?;
    }
    Ok(())
}

impl Client {
    /// A new account, or a new era of an existing one: this device is its first device.
    /// Returns the client, the first entry of the device list and the keys to publish.
    pub fn create(store: Store, account_id: &[u8], mut random: Random, now: u64, era: u32, previous_era_head: [u8; 64]) -> Result<(Self, Published, Maintenance)> {
        let mut device_id = [0u8; DEVICE_ID];
        random(&mut device_id);
        let mut client = Self { device: Device::open(store, account_id, &device_id, random) };
        let (identity, public_key) = client.new_identity()?;
        let entry = Entry { account_id: account_id.to_vec(), era, seq: 0, previous: [0; 64], previous_era_head, device_id, signer: device_id, time: now, action: EntryAction::Add { identity: public_key.clone(), suites: FLOOR.to_vec() } };
        let encoded = entry.encode()?;
        let signed = entry.sign(&identity, &public_key, &client.device.random())?;
        let list = if era == 0 { DeviceList::start(&encoded, &signed, None)? } else { DeviceList::start_first_seen(&encoded, &signed)? };
        let mut batch = Batch::new();
        batch.put(DIRECTORY, account_id, &Listed { proved: Some(list.seq), list }.encode());
        client.device.write(batch)?;
        let history: [u8; 32] = client.device.random();
        client.device.set_history(&Keyring::new(account_id, 1, Zeroizing::new(history)))?;
        let mut batch = Batch::new();
        batch.put(HISTORY_ROTATED, b"", &now.to_be_bytes());
        client.device.write(batch)?;
        let maintenance = client.maintenance(now, false)?;
        Ok((client, Published { encoded, signature: signed }, maintenance))
    }

    /// A device that is going to be added to an existing account (section 11.1). It has an
    /// identity and keys to register as pending, and no device list yet.
    pub fn join(store: Store, account_id: &[u8], mut random: Random, now: u64) -> Result<(Self, Vec<u8>, Maintenance)> {
        let mut device_id = [0u8; DEVICE_ID];
        random(&mut device_id);
        let mut client = Self { device: Device::open(store, account_id, &device_id, random) };
        let (_, public_key) = client.new_identity()?;
        let maintenance = client.maintenance(now, false)?;
        Ok((client, public_key, maintenance))
    }

    pub fn open(store: Store, account_id: &[u8], device_id: &[u8; DEVICE_ID], random: Random) -> Result<Self> {
        let client = Self { device: Device::open(store, account_id, device_id, random) };
        client.identity()?;
        Ok(client)
    }

    pub fn device(&mut self) -> &mut Device {
        &mut self.device
    }

    pub fn peer(&self) -> Peer {
        Peer { account_id: self.device.account_id().to_vec(), device_id: *self.device.device_id() }
    }

    fn new_identity(&mut self) -> Result<(signature::PrivateKey, Vec<u8>)> {
        let seeds: Zeroizing<[u8; 64]> = Zeroizing::new(self.device.random());
        let mut batch = Batch::new();
        batch.put(IDENTITY, b"", &seeds[..]);
        self.device.write(batch)?;
        self.identity()
    }

    fn identity(&self) -> Result<(signature::PrivateKey, Vec<u8>)> {
        let record = self.device.record(IDENTITY, b"")?.ok_or(Error::State)?;
        let mut reader = Reader::new(&record);
        let key = signature::PrivateKey { ed25519: Zeroizing::new(reader.array()?), ml_dsa: Zeroizing::new(reader.array()?) };
        reader.finish()?;
        let public_key = signature::public_key(&key)?;
        Ok((key, public_key))
    }

    pub fn identity_public_key(&self) -> Result<Vec<u8>> {
        Ok(self.identity()?.1)
    }

    // Own published keys

    fn own_keys(&self) -> Result<OwnKeys> {
        let mut keys = OwnKeys { setup: Vec::new(), receive: Vec::new() };
        for (_, record) in self.device.records(OWN_SETUP)? {
            let mut reader = Reader::new(&record);
            let public = SetupKey::decode(reader.vec(0, 1 << 16)?)?;
            keys.setup.push((public, SetupPrivateKey { x25519: Zeroizing::new(reader.array()?), ml_kem: Zeroizing::new(reader.array()?), frodo: Zeroizing::new(reader.array()?) }));
        }
        for (_, record) in self.device.records(OWN_RECEIVE)? {
            let mut reader = Reader::new(&record);
            let public = ReceiveKey::decode(reader.vec(0, 1 << 16)?)?;
            keys.receive.push((public, ReceivePrivateKey { x25519: Zeroizing::new(reader.array()?), ml_kem: Zeroizing::new(reader.array()?) }));
        }
        Ok(keys)
    }

    fn owner(&self, serial: u32, now: u64, lifetime: u64) -> Owner {
        Owner { account_id: self.device.account_id().to_vec(), device_id: *self.device.device_id(), serial, not_before: now, not_after: now + lifetime }
    }

    /// Publishes what is due and deletes private keys that are no longer needed.
    /// `queue_empty` says that the device has emptied its packet queue since the last call,
    /// which is when expired private keys may go (section 5.2).
    pub fn maintenance(&mut self, now: u64, queue_empty: bool) -> Result<Maintenance> {
        let keys = self.own_keys()?;
        let (identity, public_key) = self.identity()?;
        let mut out = Maintenance::default();
        let mut batch = Batch::new();

        let newest = keys.receive.iter().map(|(key, _)| &key.owner).max_by_key(|owner| owner.serial);
        if newest.is_none_or(|owner| now.saturating_sub(owner.not_before) >= RECEIVE_KEY_RENEWAL) {
            let serial = newest.map_or(1, |owner| owner.serial + 1);
            let private = ReceivePrivateKey { x25519: Zeroizing::new(self.device.random()), ml_kem: Zeroizing::new(self.device.random()) };
            let key = private.public(self.owner(serial, now, RECEIVE_KEY_LIFETIME))?;
            let encoded = key.encode()?;
            let mut record = Zeroizing::new(vec(&encoded));
            record.extend_from_slice(&private.x25519[..]);
            record.extend_from_slice(&private.ml_kem[..]);
            batch.put(OWN_RECEIVE, &key.id()?, &record);
            out.receive_key = Some(Published { signature: key.sign(&identity, &public_key, &self.device.random())?, encoded });
        }
        let newest = keys.setup.iter().map(|(key, _)| &key.owner).max_by_key(|owner| owner.serial);
        if newest.is_none_or(|owner| now.saturating_sub(owner.not_before) >= SETUP_KEY_RENEWAL) {
            let serial = newest.map_or(1, |owner| owner.serial + 1);
            let private = SetupPrivateKey { x25519: Zeroizing::new(self.device.random()), ml_kem: Zeroizing::new(self.device.random()), frodo: Zeroizing::new(self.device.random()) };
            let key = private.public(self.owner(serial, now, SETUP_KEY_LIFETIME))?;
            let encoded = key.encode()?;
            let mut record = Zeroizing::new(vec(&encoded));
            record.extend_from_slice(&private.x25519[..]);
            record.extend_from_slice(&private.ml_kem[..]);
            record.extend_from_slice(&private.frodo[..]);
            batch.put(OWN_SETUP, &key.id()?, &record);
            out.setup_key = Some(Published { signature: key.sign(&identity, &public_key, &self.device.random())?, encoded });
        }
        if queue_empty {
            for (key, _) in keys.receive.iter().filter(|(key, _)| key.owner.not_after < now) {
                batch.delete(OWN_RECEIVE, &key.id()?);
            }
            for (key, _) in keys.setup.iter().filter(|(key, _)| key.owner.not_after < now) {
                batch.delete(OWN_SETUP, &key.id()?);
            }
        }
        if !batch.is_empty() {
            self.device.write(batch)?;
        }
        if queue_empty {
            // Setups accepted before every key still held existed can no longer be replayed.
            let held = self.own_keys()?;
            let oldest = held.setup.iter().map(|(key, _)| key.owner.not_before).chain(held.receive.iter().map(|(key, _)| key.owner.not_before)).min();
            if let Some(oldest) = oldest {
                self.device.forget_setups_before(oldest)?;
            }
        }
        out.rotate_history = self.device.history().is_ok() && self.history_rotation_due(now)?;
        out.policy_expired = self.policy()?.is_none_or(|policy| now > policy.expires);
        Ok(out)
    }

    fn current_receive_key_id(&self) -> Result<[u8; 32]> {
        let keys = self.own_keys()?;
        keys.receive.iter().max_by_key(|(key, _)| key.owner.serial).ok_or(Error::State)?.0.id()
    }

    // Policy and checkpoints

    pub fn accept_policy(&mut self, signed: &[u8], roots: &[Vec<u8>], now: u64) -> Result<u64> {
        let held = self.policy()?.map_or(0, |policy| policy.serial);
        let policy = policy::accept(signed, roots, held, now)?;
        let mut batch = Batch::new();
        batch.put(POLICY, b"", &policy.encode()?);
        self.device.write(batch)
    }

    pub fn policy(&self) -> Result<Option<Policy>> {
        self.device.record(POLICY, b"")?.map(|record| Policy::decode(&record)).transpose()
    }

    /// The policy, if it lets this client write with a suite it implements.
    fn writing_policy(&self) -> Result<Policy> {
        let policy = self.policy()?.ok_or(Error::State)?;
        if policy.write_suites_for(FLOOR).is_empty() || policy.min_protocol_version > PROTOCOL_VERSION {
            return Err(Error::State);
        }
        Ok(policy)
    }

    /// Accepts a checkpoint: signed by the log, cosigned by a quorum, and an extension of
    /// the one held. `consistency` is ignored for the first checkpoint.
    pub fn accept_checkpoint(&mut self, note: &[u8], consistency: &[Hash], now: u64) -> Result<u64> {
        let policy = self.policy()?.ok_or(Error::State)?;
        let new = checkpoint::verify(note, &policy, now)?;
        if let Some(held) = self.checkpoint()? {
            checkpoint::extends(&held, &new, consistency)?;
        }
        let mut record = vec(new.origin.as_bytes());
        record.extend_from_slice(&new.size.to_be_bytes());
        record.extend_from_slice(&new.root);
        let mut batch = Batch::new();
        batch.put(CHECKPOINT, b"", &record);
        self.device.write(batch)
    }

    pub fn checkpoint(&self) -> Result<Option<Checkpoint>> {
        let Some(record) = self.device.record(CHECKPOINT, b"")? else {
            return Ok(None);
        };
        let mut reader = Reader::new(&record);
        let origin = String::from_utf8(reader.vec(1, 255)?.to_vec()).map_err(|_| Error::Input)?;
        let checkpoint = Checkpoint { origin, size: reader.u64()?, root: reader.array()? };
        reader.finish()?;
        Ok(Some(checkpoint))
    }

    // Device lists

    fn listed(&self, account_id: &[u8]) -> Result<Option<Listed>> {
        self.device.record(DIRECTORY, account_id)?.map(|record| Listed::decode(&record)).transpose()
    }

    pub fn device_list(&self, account_id: &[u8]) -> Result<Option<DeviceList>> {
        Ok(self.listed(account_id)?.map(|listed| listed.list))
    }

    /// Accepts entries of an account's device list, in order, and optionally a transparency
    /// proof for the resulting list against the checkpoint held. Entries already held are
    /// compared; a different entry at a position already held is a fork and raises an alert.
    pub fn accept_list(&mut self, account_id: &[u8], entries: &[(Vec<u8>, Vec<u8>)], proof: Option<&AccountProof>) -> Result<ListChange> {
        let own = account_id == self.device.account_id();
        let mut held = self.listed(account_id)?;
        let mut change = ListChange::default();
        let before: Vec<[u8; DEVICE_ID]> = held.as_ref().map(|listed| listed.list.active.iter().map(|member| member.device_id).collect()).unwrap_or_default();
        for (encoded, signed) in entries {
            let entry = Entry::decode(encoded)?;
            if entry.account_id != account_id {
                return Err(Error::Rejected);
            }
            match &mut held {
                None => {
                    let list = if entry.era == 0 { DeviceList::start(encoded, signed, None)? } else { DeviceList::start_first_seen(encoded, signed)? };
                    held = Some(Listed { list, proved: None });
                }
                Some(listed) if entry.era == listed.list.era && entry.seq <= listed.list.seq => {
                    if listed.list.heads[entry.seq as usize] != entry_hash(encoded, signed) {
                        self.alert(b"device list fork")?;
                        return Err(Error::Rejected);
                    }
                }
                Some(listed) if entry.seq == 0 && Some(entry.era) == listed.list.era.checked_add(1) => {
                    let list = DeviceList::start(encoded, signed, Some(&listed.list))?;
                    held = Some(Listed { list, proved: None });
                    change.new_era = true;
                }
                Some(listed) => listed.list.apply(encoded, signed)?,
            }
        }
        let mut listed = held.ok_or(Error::Input)?;
        if let Some(proof) = proof {
            let checkpoint = self.checkpoint()?.ok_or(Error::State)?;
            let state = AccountState { account_id, era: listed.list.era, seq: listed.list.seq, entry_hash: &listed.list.head, genesis_hash: &listed.list.genesis };
            transparency::verify_account(checkpoint.size, &checkpoint.root, &state, proof)?;
            listed.proved = Some(listed.list.seq);
        } else if own {
            // The device signs or verifies its own account's entries itself; the daily
            // self-check against the log is separate.
            listed.proved = Some(listed.list.seq);
        }
        let after: Vec<[u8; DEVICE_ID]> = listed.list.active.iter().map(|member| member.device_id).collect();
        change.added = after.iter().filter(|id| !before.contains(id)).copied().collect();
        change.removed = before.iter().filter(|id| !after.contains(id)).copied().collect();
        let mut batch = Batch::new();
        if proof.is_some() {
            if let Some((era, seq, head)) = observed_list(&self.device, account_id)? {
                if era == listed.list.era && seq <= listed.list.seq &&
                    !listed.list.heads[seq as usize].starts_with(&head) {
                    self.alert(b"device list fork")?;
                    return Err(Error::Rejected);
                }
                if (listed.list.era, listed.list.seq) >= (era, seq) {
                    batch.delete(OBSERVED_LIST, account_id);
                }
            }
        }
        batch.put(DIRECTORY, account_id, &listed.encode());
        self.device.write(batch)?;
        // Sessions with devices that left the account are destroyed.
        for device_id in &change.removed {
            self.device.drop_peer(&Peer { account_id: account_id.to_vec(), device_id: *device_id })?;
        }
        Ok(change)
    }

    /// The daily check of the device's own account (section 12.4): the log must record
    /// exactly the list this device holds.
    pub fn check_own_account(&mut self, proof: &AccountProof) -> Result<()> {
        let listed = self.listed(self.device.account_id())?.ok_or(Error::State)?;
        let checkpoint = self.checkpoint()?.ok_or(Error::State)?;
        let state = AccountState { account_id: self.device.account_id(), era: listed.list.era, seq: listed.list.seq, entry_hash: &listed.list.head, genesis_hash: &listed.list.genesis };
        if transparency::verify_account(checkpoint.size, &checkpoint.root, &state, proof).is_err() {
            self.alert(b"own account differs in the log")?;
            return Err(Error::Rejected);
        }
        Ok(())
    }

    fn append_own(&mut self, device_id: [u8; DEVICE_ID], action: EntryAction, now: u64) -> Result<Published> {
        let account_id = self.device.account_id().to_vec();
        let mut listed = self.listed(&account_id)?.ok_or(Error::State)?;
        let (identity, public_key) = self.identity()?;
        let entry = Entry { account_id: account_id.clone(), era: listed.list.era, seq: listed.list.seq + 1, previous: listed.list.head, previous_era_head: [0; 64], device_id, signer: *self.device.device_id(), time: now, action };
        let encoded = entry.encode()?;
        let signed = entry.sign(&identity, &public_key, &self.device.random())?;
        listed.list.apply(&encoded, &signed)?;
        listed.proved = Some(listed.list.seq);
        let mut batch = Batch::new();
        if entry.action == EntryAction::Remove {
            batch.put(LAST_REMOVAL, &device_id, &crate::encoding::frame(&[&encoded, &signed]));
        } else {
            batch.delete(LAST_REMOVAL, &device_id);
        }
        batch.put(DIRECTORY, &account_id, &listed.encode());
        self.device.write(batch)?;
        Ok(Published { encoded, signature: signed })
    }

    /// Proof for a service that this device holds its identity key: a signature over a value
    /// the service names. The purpose is used for nothing else, so the signature cannot
    /// stand for an entry, a key or a message.
    pub fn prove_device(&mut self, challenge: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if challenge.is_empty() || challenge.len() > 1024 {
            return Err(Error::Input);
        }
        let (identity, public_key) = self.identity()?;
        let signed = signature::sign(&identity, &public_key, SERVICE_PROOF_PURPOSE, challenge, &self.device.random())?;
        Ok((signed, public_key))
    }

    /// Adds a device to this account. The caller has completed the linking procedure.
    pub fn add_device(&mut self, device_id: [u8; DEVICE_ID], identity_public_key: &[u8], now: u64) -> Result<Published> {
        self.append_own(device_id, EntryAction::Add { identity: identity_public_key.to_vec(), suites: FLOOR.to_vec() }, now)
    }

    /// Removes a device from this account and destroys the sessions with it. The history
    /// key must be rotated afterwards.
    pub fn remove_device(&mut self, device_id: [u8; DEVICE_ID], now: u64) -> Result<Published> {
        let listed = self.listed(self.device.account_id())?.ok_or(Error::State)?;
        let previous = self.device.record(LAST_REMOVAL, &device_id)?;
        let published = if let Some(record) = previous.filter(|_| !listed.list.active.iter().any(|member| member.device_id == device_id)) {
            let parts = crate::encoding::unframe(&record)?;
            let [encoded, signature] = parts.as_slice() else { return Err(Error::State) };
            let entry = Entry::decode(encoded)?;
            if entry.era != listed.list.era || listed.list.heads.get(entry.seq as usize) != Some(&entry_hash(encoded, signature)) {
                return Err(Error::State);
            }
            Published { encoded: encoded.to_vec(), signature: signature.to_vec() }
        } else {
            self.append_own(device_id, EntryAction::Remove, now)?
        };
        self.device.drop_peer(&Peer { account_id: self.device.account_id().to_vec(), device_id })?;
        Ok(published)
    }

    /// Devices to send to for these accounts: active, confirmed by the log, and not this one.
    pub fn recipients(&self, accounts: &[Vec<u8>]) -> Result<Vec<Peer>> {
        let mut out = Vec::new();
        for account_id in accounts {
            if observed_list(&self.device, account_id)?.is_some() { return Err(Error::State); }
            let listed = self.listed(account_id)?.ok_or(Error::State)?;
            for member in &listed.list.active {
                let confirmed = listed.proved.is_some_and(|seq| member.added_seq <= seq);
                let this = account_id == self.device.account_id() && &member.device_id == self.device.device_id();
                if confirmed && !this && member.suites.contains(&SUITE) {
                    out.push(Peer { account_id: account_id.clone(), device_id: member.device_id });
                }
            }
        }
        Ok(out)
    }

    // Published keys of others

    /// Accepts the published keys of a device (section 5.4).
    pub fn accept_keys(&mut self, peer: &Peer, setup_key: Option<(&[u8], &[u8])>, receive_key: Option<(&[u8], &[u8])>, now: u64) -> Result<u64> {
        let listed = self.listed(&peer.account_id)?.ok_or(Error::State)?;
        let (mut held_setup, mut held_receive) = self.peer_keys(peer)?;
        if let Some((encoded, signed)) = setup_key {
            let serial = held_setup.as_ref().map_or(0, |key| key.owner.serial);
            let key = listed.list.accept_setup_key(encoded, signed, now, serial)?;
            if key.owner.device_id != peer.device_id {
                return Err(Error::Rejected);
            }
            held_setup = Some(key);
        }
        if let Some((encoded, signed)) = receive_key {
            let serial = held_receive.as_ref().map_or(0, |key| key.owner.serial);
            let key = listed.list.accept_receive_key(encoded, signed, now, serial)?;
            if key.owner.device_id != peer.device_id {
                return Err(Error::Rejected);
            }
            held_receive = Some(key);
        }
        let mut record = match &held_setup {
            Some(key) => vec(&key.encode()?),
            None => vec(&[]),
        };
        record.extend_from_slice(&match &held_receive {
            Some(key) => vec(&key.encode()?),
            None => vec(&[]),
        });
        let mut batch = Batch::new();
        batch.put(PEER_KEYS, &crate::encoding::frame(&[&peer.account_id, &peer.device_id]), &record);
        self.device.write(batch)
    }

    fn peer_keys(&self, peer: &Peer) -> Result<(Option<SetupKey>, Option<ReceiveKey>)> {
        let Some(record) = self.device.record(PEER_KEYS, &crate::encoding::frame(&[&peer.account_id, &peer.device_id]))? else {
            return Ok((None, None));
        };
        let mut reader = Reader::new(&record);
        let setup = reader.vec(0, 1 << 16)?;
        let receive = reader.vec(0, 1 << 16)?;
        Ok((if setup.is_empty() { None } else { Some(SetupKey::decode(setup)?) }, if receive.is_empty() { None } else { Some(ReceiveKey::decode(receive)?) }))
    }

    // Alerts

    fn alert(&mut self, reason: &[u8]) -> Result<()> {
        let mut batch = Batch::new();
        batch.put(ALERT, b"", reason);
        self.device.write(batch)?;
        Ok(())
    }

    /// The reason sending is stopped, if it is.
    pub fn alerted(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.device.record(ALERT, b"")?.map(|record| record.to_vec()))
    }

    /// The user has resolved the alert.
    pub fn clear_alert(&mut self) -> Result<u64> {
        let mut batch = Batch::new();
        batch.delete(ALERT, b"");
        self.device.write(batch)
    }

    fn may_send(&self) -> Result<()> {
        if self.alerted()?.is_some() {
            Err(Error::State)
        } else {
            Ok(())
        }
    }

    // Sessions

    /// Creates the sending session to a device, with keys accepted before. `psk` is empty
    /// except while linking. Returns the transcript of the setup.
    pub fn prepare_session(&mut self, peer: &Peer, psk: &[u8], now: u64) -> Result<[u8; 64]> {
        self.may_send()?;
        let policy = self.writing_policy()?;
        if !policy.allows_new_sessions(now) {
            return Err(Error::State);
        }
        let own = self.listed(self.device.account_id())?;
        let theirs = self.listed(&peer.account_id)?.ok_or(Error::State)?;
        let member = theirs.list.member(&peer.device_id).ok_or(Error::Rejected)?;
        let (setup_key, receive_key) = self.peer_keys(peer)?;
        let setup_key = setup_key.ok_or(Error::State)?;
        let receive_key = receive_key.filter(|key| key.owner.valid_at(now));
        let (identity, public_key) = self.identity()?;
        // While linking, the new device has no list of its own yet and states the one it
        // was shown.
        let own_list = own.as_ref().map_or(&theirs.list, |listed| &listed.list);
        let claims = Claims {
            sender_account_id: self.device.account_id().to_vec(),
            sender_device_id: *self.device.device_id(),
            sender_era: own_list.era,
            sender_seq: own_list.seq,
            sender_head: head32(&own_list.head),
            recipient_era: theirs.list.era,
            recipient_seq: theirs.list.seq,
            recipient_head: head32(&theirs.list.head),
        };
        let identity_key_id = signature::identity_key_id(&member.identity)?;
        let recipient = setup::Device { account_id: &peer.account_id, device_id: &peer.device_id, identity_key_id: &identity_key_id };
        let randomness = Randomness { ephemeral: Zeroizing::new(self.device.random()), ml_kem: Zeroizing::new(self.device.random()), frodo: Zeroizing::new(self.device.random()), nonce: self.device.random(), signature: Zeroizing::new(self.device.random()) };
        let sent = setup::send(&identity, &public_key, &claims, &recipient, &setup_key, receive_key.as_ref(), now, psk, &randomness)?;
        let transcript = sent.transcript;
        let receive_key_id = match &receive_key {
            Some(key) => key.id()?,
            None => [0u8; 32],
        };
        self.device.add_session(peer, sent, receive_key_id, now)?;
        let mut batch = Batch::new();
        batch.put(DEEP_STEP, &crate::encoding::frame(&[&peer.account_id, &peer.device_id]), &now.to_be_bytes());
        self.device.write(batch)?;
        Ok(transcript)
    }

    /// What this device tells `peer` about the lists it sees.
    fn state_for(&self, peer: &Peer) -> Result<State> {
        let own = self.listed(self.device.account_id())?.ok_or(Error::State)?;
        let theirs = self.listed(&peer.account_id)?.ok_or(Error::State)?;
        let mut sender_receive_key = [0u8; 8];
        sender_receive_key.copy_from_slice(&self.current_receive_key_id()?[..8]);
        Ok(State {
            sender_era: own.list.era,
            sender_seq: own.list.seq,
            sender_head: head16(&own.list.head),
            recipient_era: theirs.list.era,
            recipient_seq: theirs.list.seq,
            recipient_head: head16(&theirs.list.head),
            sender_receive_key,
        })
    }

    /// Takes the steps that are due on the sessions to these devices, oldest epochs first,
    /// at most 16 (section 7.4). Returns the devices whose next packet carries a step.
    fn take_steps(&mut self, recipients: &[Peer], policy: &Policy, now: u64) -> Result<Vec<Peer>> {
        let mut due = Vec::new();
        let mut pending = Vec::new();
        for (peer, _, started, waiting) in self.device.sessions()? {
            if !recipients.contains(&peer) {
                continue;
            }
            if waiting {
                pending.push(peer);
                continue;
            }
            let (_, receive_key) = self.peer_keys(&peer)?;
            let Some(receive_key) = receive_key.filter(|key| key.owner.valid_at(now)) else {
                continue;
            };
            if self.device.step_due(&peer, &receive_key.id()?, now)? {
                due.push((started, peer, receive_key));
            }
        }
        due.sort_by_key(|(started, ..)| *started);
        due.truncate(crate::device::STEPS_PER_MESSAGE);
        for (_, peer, receive_key) in due {
            let name = crate::encoding::frame(&[&peer.account_id, &peer.device_id]);
            let last_deep = self.device.record(DEEP_STEP, &name)?.and_then(|record| record[..].try_into().ok().map(u64::from_be_bytes)).unwrap_or(0);
            let deep = policy.deep_step_days > 0 && now.saturating_sub(last_deep) >= u64::from(policy.deep_step_days) * DAY;
            let setup_key = if deep { self.peer_keys(&peer)?.0.filter(|key| key.owner.valid_at(now)) } else { None };
            self.device.step(&peer, &receive_key, setup_key.as_ref(), now)?;
            if setup_key.is_some() {
                let mut batch = Batch::new();
                batch.put(DEEP_STEP, &name, &now.to_be_bytes());
                self.device.write(batch)?;
            }
            pending.push(peer);
        }
        Ok(pending)
    }

    /// Packets of a message already sent, for devices whose sessions exist now. Each device
    /// must be in the verified list of its account, as for `send`, and sending must not be
    /// stopped by an alert.
    pub fn send_remaining(&mut self, conversation_id: &[u8], message_id: &[u8; 16], devices: &[Peer]) -> Result<(Vec<crate::device::Addressed>, u64)> {
        self.may_send()?;
        self.may_send_to(conversation_id, devices.iter().map(|peer| &peer.account_id[..]))?;
        for peer in devices {
            if !self.recipients(std::slice::from_ref(&peer.account_id))?.contains(peer) {
                return Err(Error::State);
            }
        }
        self.device.send_remaining(conversation_id, message_id, devices)
    }

    /// Sends a message to every device of these accounts. The sender's own account is among
    /// them, so that its other devices receive the message too.
    pub fn send(&mut self, conversation_id: &[u8], accounts: &[Vec<u8>], retention: u8, content: &Content, now: u64) -> Result<Outgoing> {
        self.may_send()?;
        self.may_send_to(conversation_id, accounts.iter().map(|account_id| &account_id[..]))?;
        let policy = self.writing_policy()?;
        let recipients = self.recipients(accounts)?;
        let stepping = self.take_steps(&recipients, &policy, now)?;
        // A state section goes with every step or setup, and with the first packet after
        // what this device would say has changed.
        let mut states = Vec::new();
        let mut batch = Batch::new();
        for peer in &recipients {
            if !self.device.has_session(peer)? {
                continue;
            }
            let state = self.state_for(peer)?;
            let name = crate::encoding::frame(&[&peer.account_id, &peer.device_id]);
            let last = self.device.record(STATE_SENT, &name)?;
            if stepping.contains(peer) || last.is_none_or(|last| last[..] != state.encode()[..]) {
                batch.put(STATE_SENT, &name, &state.encode());
                states.push((peer.clone(), state));
            }
        }
        if !batch.is_empty() {
            self.device.write(batch)?;
        }
        self.device.send(conversation_id, retention, content, &recipients, &states)
    }

    // Membership of conversations (section 8.7)

    /// The membership chain held for a conversation, if any.
    pub fn membership(&self, conversation_id: &[u8]) -> Result<Option<Membership>> {
        self.device.record(MEMBERSHIP, conversation_id)?.map(|record| Membership::decode(&record)).transpose()
    }

    /// A conversation that has a chain is sent to only while it has not forked, while this
    /// account is a member, and only to its members (section 8.7).
    fn may_send_to<'a>(&self, conversation_id: &[u8], mut accounts: impl Iterator<Item = &'a [u8]>) -> Result<()> {
        let Some(held) = self.membership(conversation_id)? else {
            return Ok(());
        };
        if held.forked || !held.is_member(self.device.account_id()) {
            return Err(Error::State);
        }
        if accounts.any(|account_id| !held.is_member(account_id)) {
            return Err(Error::Rejected);
        }
        Ok(())
    }

    /// Signs the next entry of a conversation's chain, or its first entry if none is held.
    /// Nothing is stored: the caller gives the entry to the service and then accepts it with
    /// `accept_membership`, like any other, once the service has appended it.
    pub fn sign_membership(&mut self, conversation_id: &[u8], changes: Vec<Change>, now: u64) -> Result<Published> {
        let held = self.membership(conversation_id)?;
        if held.as_ref().is_some_and(|held| held.forked) {
            return Err(Error::State);
        }
        let own = self.listed(self.device.account_id())?.ok_or(Error::State)?;
        let mut signer_head = [0u8; membership::SHORT_HEAD];
        signer_head.copy_from_slice(&own.list.head[..membership::SHORT_HEAD]);
        let entry = membership::Entry {
            suite: SUITE,
            conversation_id: conversation_id.to_vec(),
            seq: match &held {
                Some(held) => held.seq.checked_add(1).ok_or(Error::State)?,
                None => 0,
            },
            previous: held.as_ref().map_or([0u8; 64], Membership::head),
            signer_account_id: self.device.account_id().to_vec(),
            signer_device_id: *self.device.device_id(),
            signer_era: own.list.era,
            signer_seq: own.list.seq,
            signer_head,
            time: held.as_ref().map_or(now, |held| now.max(held.time)),
            changes,
        };
        // The rules are checked before signing, so that this device never signs an entry
        // that its peers would refuse.
        Membership::apply(held.as_ref(), &entry, [0u8; 64])?;
        let (identity, public_key) = self.identity()?;
        let signature = entry.sign(&identity, &public_key, &self.device.random())?;
        Ok(Published { encoded: entry.encode()?, signature })
    }

    /// Accepts entries of a conversation's chain, in order. Entries already held are compared:
    /// a different one marks the conversation as forked, stops sending to it and is refused.
    /// When the device lists of some signers must be fetched first, nothing is applied and
    /// the actions say which.
    pub fn accept_membership(&mut self, conversation_id: &[u8], entries: &[(Vec<u8>, Vec<u8>)], now: u64) -> Result<(Option<u32>, Vec<Action>)> {
        let held = self.membership(conversation_id)?;
        let policy = self.policy()?.ok_or(Error::State)?;
        let accepted = Membership::accept(held.as_ref(), conversation_id, entries, |suite| policy.may_read(suite), &ListedSigners { client: self }, now)?;
        match accepted {
            Accepted::Applied(state) => {
                let mut batch = Batch::new();
                batch.put(MEMBERSHIP, conversation_id, &state.encode());
                self.device.write(batch)?;
                Ok((Some(state.seq), Vec::new()))
            }
            Accepted::Fetch(accounts) => Ok((None, accounts.into_iter().map(Action::FetchList).collect())),
            Accepted::Fork => {
                self.mark_forked(held)?;
                Err(Error::Rejected)
            }
        }
    }

    /// Compares what a member says it holds with the chain held (section 8.7). A fork stops
    /// sending to the conversation.
    pub fn observe_membership(&mut self, conversation_id: &[u8], seq: u32, head: &[u8]) -> Result<Observation> {
        let Some(held) = self.membership(conversation_id)? else {
            return Ok(Observation::Behind);
        };
        let observation = held.observe(seq, head)?;
        if observation == Observation::Fork {
            self.mark_forked(Some(held))?;
        }
        Ok(observation)
    }

    fn mark_forked(&mut self, held: Option<Membership>) -> Result<()> {
        let mut held = held.ok_or(Error::State)?;
        if !held.forked {
            held.forked = true;
            let mut batch = Batch::new();
            batch.put(MEMBERSHIP, &held.conversation_id.clone(), &held.encode());
            self.device.write(batch)?;
        }
        Ok(())
    }

    /// Drops the chain of a conversation that this device no longer keeps, for instance when
    /// the conversation is deleted. Accepting its entries again starts from the first.
    pub fn forget_membership(&mut self, conversation_id: &[u8]) -> Result<u64> {
        let mut batch = Batch::new();
        batch.delete(MEMBERSHIP, conversation_id);
        self.device.write(batch)
    }

    // Receiving

    fn compare(&mut self, account_id: &[u8], era: u32, seq: u32, head: &[u8], actions: &mut Vec<Action>) -> Result<()> {
        let mut batch = Batch::new();
        stage_observation(&self.device, &mut batch, account_id, era, seq, head, actions)?;
        if !batch.is_empty() { self.device.write(batch)?; }
        Ok(())
    }

    /// Section 12.5 for a state section.
    fn check_state(&mut self, from: &Peer, state: &State, actions: &mut Vec<Action>) -> Result<()> {
        let own = self.device.account_id().to_vec();
        self.compare(&own, state.recipient_era, state.recipient_seq, &state.recipient_head, actions)?;
        self.compare(&from.account_id, state.sender_era, state.sender_seq, &state.sender_head, actions)?;
        let (_, receive_key) = self.peer_keys(from)?;
        let known = match receive_key {
            Some(key) => key.id()?[..8] == state.sender_receive_key,
            None => false,
        };
        if !known {
            actions.push(Action::FetchKeys(from.clone()));
        }
        Ok(())
    }

    /// A device that has left its account, or whose setup failed its signature within the
    /// hour, is not listened to: nothing it sends is opened or kept (sections 7.3 and 11).
    fn listens_to(&self, from: &Peer, now: u64) -> Result<()> {
        if self.ignored(from, now)? || self.listed(&from.account_id)?.is_some_and(|listed| listed.list.removed.contains(&from.device_id)) {
            return Err(Error::Rejected);
        }
        Ok(())
    }

    fn ignored(&self, peer: &Peer, now: u64) -> Result<bool> {
        let name = crate::encoding::frame(&[&peer.account_id, &peer.device_id]);
        Ok(self.device.record(IGNORED, &name)?.and_then(|record| record[..].try_into().ok().map(u64::from_be_bytes)).is_some_and(|until| now < until))
    }

    // The envelope has not been authenticated yet. Reserve a separate bounded
    // window for enrolled sibling devices, never an exemption based on a claimed id.
    fn charge_setup(&mut self, from: &Peer, now: u64) -> Result<()> {
        let own = from.account_id == self.device.account_id();
        if !own && self.is_verified(&from.account_id)? {
            return Ok(());
        }
        let sibling = own && &from.device_id != self.device.device_id()
            && self.listed(&from.account_id)?.is_some_and(|listed| {
                listed.proved == Some(listed.list.seq)
                    && listed.list.member(self.device.device_id()).is_some()
                    && listed.list.member(&from.device_id).is_some()
            });
        // Keep the existing storage key for unverified senders across upgrades.
        let scope: &[u8] = if sibling { b"siblings" } else { b"" };
        let record = self.device.record(UNKNOWN_SETUPS, scope)?;
        let mut times: Vec<u64> = record.map(|record| record.chunks_exact(8).filter_map(|chunk| chunk.try_into().ok().map(u64::from_be_bytes)).collect()).unwrap_or_default();
        times.retain(|time| now.saturating_sub(*time) < HOUR);
        if times.len() >= UNKNOWN_SETUPS_PER_HOUR {
            return Err(Error::Waiting);
        }
        times.push(now);
        let mut batch = Batch::new();
        batch.put(UNKNOWN_SETUPS, scope, &times.iter().flat_map(|time| time.to_be_bytes()).collect::<Vec<u8>>());
        self.device.write(batch)?;
        Ok(())
    }

    /// Sections 7.3 and 12.5 for a setup carried by a packet.
    fn accept_setup(&mut self, from: &Peer, (header, sealed): (&[u8], &[u8]), psk: &[u8], now: u64, actions: &mut Vec<Action>) -> Result<[u8; 64]> {
        let policy = self.policy()?.ok_or(Error::State)?;
        if !policy.may_read(SUITE) {
            return Err(Error::Rejected);
        }
        if self.ignored(from, now)? {
            return Err(Error::Rejected);
        }
        let decoded = setup::Header::decode(header)?;
        if psk.is_empty() {
            self.charge_setup(from, now)?;
        }
        let keys = self.own_keys()?;
        let (setup_key, setup_private_key) = keys.setup_key(&decoded.setup_key_id).ok_or(Error::Rejected)?;
        let receive_key = if decoded.receive_key_id == [0u8; 32] { None } else { Some(keys.receive_key(&decoded.receive_key_id).ok_or(Error::Rejected)?) };
        let public_key = self.identity()?.1;
        let identity_key_id = signature::identity_key_id(&public_key)?;
        let own = Own { device: setup::Device { account_id: self.device.account_id(), device_id: self.device.device_id(), identity_key_id: &identity_key_id }, setup_key, setup_private_key, receive_key };
        let opened = setup::receive(header, sealed, &own, now, psk)?;

        // Step 5: the sender's device, from the sender's device list.
        if opened.claims.sender_account_id != from.account_id || opened.claims.sender_device_id != from.device_id {
            return Err(Error::Rejected);
        }
        let Some(listed) = self.listed(&from.account_id)? else {
            actions.push(Action::FetchList(from.account_id.clone()));
            return Err(Error::Waiting);
        };
        let Some(member) = listed.list.member(&from.device_id) else {
            if opened.claims.sender_era != listed.list.era || opened.claims.sender_seq > listed.list.seq {
                actions.push(Action::FetchList(from.account_id.clone()));
                return Err(Error::Waiting);
            }
            return Err(Error::Rejected);
        };
        let identity = member.identity.clone();
        let accepted = match opened.verify(&identity) {
            Ok(accepted) => accepted,
            Err(error) => {
                let mut batch = Batch::new();
                batch.put(IGNORED, &crate::encoding::frame(&[&from.account_id, &from.device_id]), &(now + HOUR).to_be_bytes());
                self.device.write(batch)?;
                return Err(error);
            }
        };
        // Step 6: what the sender believes about this account, and about its own.
        let own_account = self.device.account_id().to_vec();
        if self.listed(&own_account)?.is_some() {
            self.compare(&own_account, accepted.claims.recipient_era, accepted.claims.recipient_seq, &accepted.claims.recipient_head, actions)?;
            self.compare(&from.account_id, accepted.claims.sender_era, accepted.claims.sender_seq, &accepted.claims.sender_head, actions)?;
        }
        let transcript = accepted.transcript;
        self.device.accept_setup(from, &accepted, now)?;
        Ok(transcript)
    }

    /// Accepts the setup of a packet without opening the packet, and returns its
    /// transcript. Used while linking, where the setup mixes in the secret of the code.
    pub fn accept_linking_setup(&mut self, from: &Peer, packet: &[u8], psk: &[u8], now: u64) -> Result<[u8; 64]> {
        let parsed = Packet::decode(packet)?;
        let (header, sealed) = parsed.setup.ok_or(Error::Input)?;
        if psk.is_empty() {
            return Err(Error::Input);
        }
        let transcript = self.accept_setup(from, (header, sealed), psk, now, &mut Vec::new())?;
        // Only a session made with the secret of a link code may carry a whole history key.
        let mut batch = Batch::new();
        batch.put(LINKED, &Self::name(from), &parsed.sid);
        self.device.write(batch)?;
        Ok(transcript)
    }

    /// The legacy account hint is retained for wire compatibility only.
    pub fn receive(&mut self, delivery: &Delivery, _known_account: bool, now: u64) -> Result<Inbound> {
        let mut actions = Vec::new();
        let parsed = Packet::decode(delivery.packet)?;
        self.listens_to(delivery.from, now)?;
        // The setup travels with every packet until the service has accepted one; it is
        // processed once.
        if let Some((header, sealed)) = parsed.setup.filter(|_| !self.device.has_receiver(delivery.from, &parsed.sid).unwrap_or(false)) {
            match self.accept_setup(delivery.from, (header, sealed), b"", now, &mut actions) {
                Ok(_) => {}
                // A setup seen before is refused and the packet may still be new; one that
                // failed its signature has made the device ignored.
                Err(Error::Rejected) => self.listens_to(delivery.from, now)?,
                // The setup cannot be checked yet: the packet is kept, and `retry` checks
                // the setup again (section 7.7).
                Err(Error::Waiting) => return Err(self.device.hold(delivery, now, now).err().unwrap_or(Error::Waiting)),
                Err(error) => return Err(error),
            }
        }
        let keys = self.own_keys()?;
        let mut incoming = self.device.receive(delivery, &keys, now)?;
        if let Some(state) = incoming.content_key.state.clone() {
            self.check_state(delivery.from, &state, &mut actions)?;
        }
        incoming.generation = self.device.generation();
        Ok(Inbound { incoming, actions })
    }

    /// A packet whose message was deleted before it arrived (section 8.5): the session
    /// advances and no key is kept. A packet that cannot be processed yet is kept, like that
    /// of a message, and `retry` processes it later.
    ///
    /// The deleted message may be the first of its session: the setup it carries is accepted
    /// here as it would be with the message, or later packets could never be opened.
    pub fn receive_deleted(&mut self, from: &Peer, content_hash: &[u8; 64], packet: &[u8], known_account: bool, now: u64) -> Result<(u64, Vec<Action>)> {
        self.receive_deleted_at(from, content_hash, packet, known_account, now, now)
    }

    /// `arrived` is when the packet first reached this device.
    fn receive_deleted_at(&mut self, from: &Peer, content_hash: &[u8; 64], packet: &[u8], known_account: bool, now: u64, arrived: u64) -> Result<(u64, Vec<Action>)> {
        match self.process_deleted(from, content_hash, packet, known_account, now) {
            // The setup cannot be checked yet, or the packet needs a step that has not
            // arrived: it is kept, and `retry` processes it later. The session it may set up
            // is needed by every later packet.
            Err(Error::Waiting) => {
                let delivery = Delivery { from, conversation_id: &[], message_id: &[0; 16], content_hash, packet };
                Err(self.device.hold(&delivery, now, arrived).err().unwrap_or(Error::Waiting))
            }
            other => other,
        }
    }

    fn process_deleted(&mut self, from: &Peer, content_hash: &[u8; 64], packet: &[u8], _known_account: bool, now: u64) -> Result<(u64, Vec<Action>)> {
        let mut actions = Vec::new();
        let parsed = Packet::decode(packet)?;
        self.listens_to(from, now)?;
        if let Some((header, sealed)) = parsed.setup.filter(|_| !self.device.has_receiver(from, &parsed.sid).unwrap_or(false)) {
            match self.accept_setup(from, (header, sealed), b"", now, &mut actions) {
                Ok(_) => {}
                Err(Error::Rejected) => self.listens_to(from, now)?,
                Err(error) => return Err(error),
            }
        }
        let keys = self.own_keys()?;
        let (_, state) = self.device.receive_deleted_state(from, content_hash, packet, &keys, now)?;
        if let Some(state) = state { self.check_state(from, &state, &mut actions)?; }
        Ok((self.device.generation(), actions))
    }

    /// Sessions of a peer with packets kept waiting.
    pub fn waiting_sessions(&self, from: &Peer, now: u64) -> Result<Vec<[u8; 8]>> {
        self.device.waiting_sessions(from, now)
    }

    /// Packets may be waiting for their setup to be checked. Recheck verification on retry.
    fn retry_setup(&mut self, from: &Peer, sid: &[u8], now: u64) -> Result<()> {
        self.listens_to(from, now)?;
        if self.device.has_receiver(from, sid)? {
            return Ok(());
        }
        for packet in self.device.waiting_setups(from, sid)? {
            let Some((header, sealed)) = Packet::decode(&packet)?.setup else { continue };
            match self.accept_setup(from, (header, sealed), b"", now, &mut Vec::new()) {
                Ok(_) | Err(Error::Waiting) => break,
                Err(Error::Rejected) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Tries the detached packets kept for a session again, oldest first, and returns what
    /// each one that could be processed brought. Call it with `retry` until neither brings
    /// anything: a step in a detached packet may be what later messages wait for.
    pub fn retry_detached(&mut self, from: &Peer, sid: &[u8], now: u64) -> Result<Vec<(Notice, Vec<Action>)>> {
        self.retry_setup(from, sid, now)?;
        let mut processed = Vec::new();
        loop {
            let mut progress = false;
            for kept in self.device.waiting_without_message(from, sid)?.into_iter().filter(|kept| kept.detached) {
                self.device.take_waiting(from, sid, &kept.packet)?;
                match self.receive_detached_at(from, &kept.packet, now, kept.stored_at) {
                    Ok(notice) => {
                        processed.push(notice);
                        progress = true;
                    }
                    // Kept again, with its age.
                    Err(Error::Waiting) => {}
                    Err(_) => progress = true,
                }
            }
            if !progress {
                return Ok(processed);
            }
        }
    }

    /// Tries the packets kept for a session again.
    pub fn retry(&mut self, from: &Peer, sid: &[u8], now: u64) -> Result<Vec<crate::device::Retried>> {
        self.retry_setup(from, sid, now)?;
        let keys = self.own_keys()?;
        let mut opened = Vec::new();
        loop {
            opened.extend(self.device.retry(from, sid, &keys, now)?);
            // Packets of deleted messages move the session on, and may carry the step that
            // later packets wait for.
            let mut progress = false;
            for kept in self.device.waiting_without_message(from, sid)?.into_iter().filter(|kept| !kept.detached) {
                self.device.take_waiting(from, sid, &kept.packet)?;
                match self.receive_deleted_at(from, &kept.content_hash, &kept.packet, false, now, kept.stored_at) {
                    Err(Error::Waiting) => {}
                    _ => progress = true,
                }
            }
            if !progress {
                break;
            }
        }
        for (_, _, incoming) in &opened {
            if let Some(state) = &incoming.content_key.state { self.check_state(from, state, &mut Vec::new())?; }
        }
        Ok(opened)
    }

    fn name(peer: &Peer) -> Vec<u8> {
        crate::encoding::frame(&[&peer.account_id, &peer.device_id])
    }

    /// A packet that the service delivered on its own: a step, a control payload or a
    /// history key.
    pub fn receive_detached(&mut self, from: &Peer, packet: &[u8], now: u64) -> Result<(Notice, Vec<Action>)> {
        self.receive_detached_at(from, packet, now, now)
    }

    /// `arrived` is when the packet first reached this device.
    fn receive_detached_at(&mut self, from: &Peer, packet: &[u8], now: u64, arrived: u64) -> Result<(Notice, Vec<Action>)> {
        match self.process_detached(from, packet, now) {
            // The setup cannot be checked yet, or the packet needs one that has not arrived:
            // it is kept, and `retry_detached` processes it later.
            Err(Error::Waiting) => {
                let delivery = Delivery { from, conversation_id: &[], message_id: &[0; 16], content_hash: &[0; 64], packet };
                Err(self.device.hold(&delivery, now, arrived).err().unwrap_or(Error::Waiting))
            }
            other => other,
        }
    }

    fn process_detached(&mut self, from: &Peer, packet: &[u8], now: u64) -> Result<(Notice, Vec<Action>)> {
        let mut actions = Vec::new();
        let parsed = Packet::decode(packet)?;
        self.listens_to(from, now)?;
        if let Some((header, sealed)) = parsed.setup.filter(|_| !self.device.has_receiver(from, &parsed.sid).unwrap_or(false)) {
            match self.accept_setup(from, (header, sealed), b"", now, &mut actions) {
                Ok(_) => {}
                Err(Error::Rejected) => self.listens_to(from, now)?,
                Err(error) => return Err(error),
            }
        }
        let keys = self.own_keys()?;
        let (received, _) = self.device.receive_detached(from, packet, &keys, now)?;
        if let Some(state) = &received.state {
            self.check_state(from, state, &mut actions)?;
        }
        let notice = match received.payload_type {
            PAYLOAD_NONE if received.data.is_empty() => Notice::Nothing,
            PAYLOAD_CONTROL => match Control::decode(&received.data)? {
                Control::ReplaceSession { .. } => {
                    // The sending session is of no use to the peer any more.
                    let mut batch = Batch::new();
                    batch.delete(STATE_SENT, &Self::name(from));
                    self.device.write(batch)?;
                    self.device.drop_sender(from)?;
                    Notice::SessionDropped
                }
                Control::LinkOffer => Notice::LinkOffer,
                Control::LinkAccept { offer_transcript } => Notice::LinkAccept(offer_transcript),
                Control::Verified(marks) => {
                    // Only the user's own devices say whom the user has verified.
                    if from.account_id != self.device.account_id() || self.listed(&from.account_id)?.is_none_or(|listed| listed.list.member(&from.device_id).is_none()) {
                        return Err(Error::Rejected);
                    }
                    self.apply_marks(&marks)?;
                    Notice::Verified
                }
            },
            PAYLOAD_HISTORY_KEY => {
                // History keys travel only between devices of one account.
                if from.account_id != self.device.account_id() || self.listed(&from.account_id)?.is_none_or(|listed| listed.list.member(&from.device_id).is_none()) {
                    return Err(Error::Rejected);
                }
                match received.data.first() {
                    Some(1) => {
                        let mut keyring = self.device.history()?;
                        keyring.accept_transfer(&received.data)?;
                        self.device.set_history(&keyring)?;
                    }
                    Some(2) => {
                        let linked = self.device.record(LINKED, &Self::name(from))?.is_some_and(|sid| sid[..] == parsed.sid);
                        if !linked || self.device.history().is_ok() {
                            return Err(Error::Rejected);
                        }
                        let keyring = Keyring::from_device_transfer(self.device.account_id(), &received.data)?;
                        self.device.set_history(&keyring)?;
                    }
                    _ => return Err(Error::Rejected),
                }
                Notice::HistoryKey
            }
            _ => return Err(Error::Rejected),
        };
        Ok((notice, actions))
    }

    /// Asks a peer for a new session, because the one it uses cannot be processed here
    /// (section 7.8). At most once an hour per peer; returns `None` when it is too soon.
    pub fn ask_for_session(&mut self, peer: &Peer, sid: [u8; 16], now: u64) -> Result<Option<Vec<u8>>> {
        let name = Self::name(peer);
        let last = self.device.record(ASKED, &name)?.and_then(|record| record[..].try_into().ok().map(u64::from_be_bytes));
        if last.is_some_and(|last| now.saturating_sub(last) < HOUR) {
            return Ok(None);
        }
        let (packet, _) = self.device.send_detached(peer, PAYLOAD_CONTROL, &Control::ReplaceSession { sid }.encode(), None)?;
        let mut batch = Batch::new();
        batch.put(ASKED, &name, &now.to_be_bytes());
        self.device.write(batch)?;
        Ok(Some(packet))
    }

    // Linking (section 11.1)

    /// On the active device, after scanning the code of the new device and checking its
    /// pending registration: creates the session with the secret and makes the offer.
    /// Returns the packet for the new device and the transcript of the offer.
    pub fn link_offer(&mut self, code: &linking::LinkCode, identity_public_key: &[u8], setup_key: (&[u8], &[u8]), now: u64) -> Result<(Vec<u8>, [u8; 64])> {
        if code.account_id != self.device.account_id() || signature::identity_key_id(identity_public_key)? != code.identity_key_id {
            return Err(Error::Rejected);
        }
        // The published key of the pending device verifies under the scanned identity.
        let key = SetupKey::decode(setup_key.0)?;
        if !key.verify(identity_public_key, setup_key.1) || !key.owner.belongs_to(&code.account_id, &code.device_id) || !key.owner.valid_at(now) {
            return Err(Error::Rejected);
        }
        let peer = Peer { account_id: code.account_id.clone(), device_id: code.device_id };
        let policy = self.writing_policy()?;
        if !policy.allows_new_sessions(now) {
            return Err(Error::State);
        }
        let own = self.listed(self.device.account_id())?.ok_or(Error::State)?;
        let (identity, public_key) = self.identity()?;
        let claims = Claims {
            sender_account_id: self.device.account_id().to_vec(),
            sender_device_id: *self.device.device_id(),
            sender_era: own.list.era,
            sender_seq: own.list.seq,
            sender_head: head32(&own.list.head),
            recipient_era: own.list.era,
            recipient_seq: own.list.seq,
            recipient_head: head32(&own.list.head),
        };
        let recipient = setup::Device { account_id: &peer.account_id, device_id: &peer.device_id, identity_key_id: &code.identity_key_id };
        let randomness = Randomness { ephemeral: Zeroizing::new(self.device.random()), ml_kem: Zeroizing::new(self.device.random()), frodo: Zeroizing::new(self.device.random()), nonce: self.device.random(), signature: Zeroizing::new(self.device.random()) };
        let sent = setup::send(&identity, &public_key, &claims, &recipient, &key, None, now, &code.secret[..], &randomness)?;
        let transcript = sent.transcript;
        self.device.add_session(&peer, sent, [0u8; 32], now)?;
        let (packet, _) = self.device.send_detached(&peer, PAYLOAD_CONTROL, &Control::LinkOffer.encode(), None)?;
        Ok((packet, transcript))
    }

    /// On the new device: the code to show. Its secret stays in the store until an offer
    /// has been accepted or the code has expired; a new code replaces it.
    pub fn link_code(&mut self, now: u64) -> Result<Zeroizing<Vec<u8>>> {
        let secret: [u8; 32] = self.device.random();
        let peer = self.peer();
        let code = linking::LinkCode { account_id: peer.account_id, device_id: peer.device_id, identity_key_id: signature::identity_key_id(&self.identity()?.1)?, secret: Zeroizing::new(secret), expires: now + linking::CODE_LIFETIME };
        let mut record = Zeroizing::new(secret.to_vec());
        record.extend_from_slice(&code.expires.to_be_bytes());
        let mut batch = Batch::new();
        batch.put(PENDING_LINK, b"", &record);
        self.device.write(batch)?;
        code.encode()
    }

    /// On the new device: accepts the offer made with the secret of the code it showed, and
    /// answers on a session of its own. `entries` is the account's device list as the
    /// service gives it, and the key is that of the offering device. Returns the packet
    /// with the answer and the six digits to show. One offer is accepted per code.
    pub fn link_accept(&mut self, from: &Peer, offer: &[u8], entries: &[(Vec<u8>, Vec<u8>)], setup_key: (&[u8], &[u8]), now: u64) -> Result<(Vec<u8>, u32)> {
        if from.account_id != self.device.account_id() || self.listed(self.device.account_id())?.is_some() {
            return Err(Error::State);
        }
        let record = self.device.record(PENDING_LINK, b"")?.ok_or(Error::State)?;
        let mut reader = Reader::new(&record);
        let secret: Zeroizing<[u8; 32]> = Zeroizing::new(reader.array()?);
        if now > reader.u64()? {
            return Err(Error::State);
        }
        let secret = &*secret;
        // The list is taken on trust for the moment: the offer below can only come from
        // someone who saw the code, and the digits tie it to the device in the user's hand.
        self.accept_list(&from.account_id.clone(), entries, None)?;
        let result = (|| {
            let offer_transcript = self.accept_linking_setup(from, offer, secret, now)?;
            let keys = self.own_keys()?;
            let (received, _) = self.device.receive_detached(from, offer, &keys, now)?;
            if received.payload_type != PAYLOAD_CONTROL || Control::decode(&received.data)? != Control::LinkOffer {
                return Err(Error::Rejected);
            }
            self.accept_keys(from, Some(setup_key), None, now)?;
            let accept_transcript = self.prepare_session(from, secret, now)?;
            let (packet, _) = self.device.send_detached(from, PAYLOAD_CONTROL, &Control::LinkAccept { offer_transcript }.encode(), None)?;
            Ok((packet, linking::digits(&offer_transcript, &accept_transcript)))
        })();
        let mut batch = Batch::new();
        if result.is_err() {
            // Nothing of a failed attempt stays, so that the real offer can still be taken.
            batch.delete(DIRECTORY, self.device.account_id());
        } else {
            batch.delete(PENDING_LINK, b"");
        }
        self.device.write(batch)?;
        result
    }

    /// On the active device: checks the answer of the new device. `offer_transcript` is
    /// what `link_offer` returned. Linking does not depend on the six digits it returns:
    /// the new device was identified by the code that was scanned. An application may show
    /// them on both devices as an extra comparison.
    pub fn link_digits(&mut self, from: &Peer, answer: &[u8], code: &linking::LinkCode, identity_public_key: &[u8], offer_transcript: &[u8; 64], now: u64) -> Result<u32> {
        // The new device is not in the list yet, so its setup is verified against the
        // identity key whose identifier was scanned.
        if signature::identity_key_id(identity_public_key)? != code.identity_key_id || from.device_id != code.device_id {
            return Err(Error::Rejected);
        }
        let parsed = Packet::decode(answer)?;
        let (header, sealed) = parsed.setup.ok_or(Error::Input)?;
        let decoded = setup::Header::decode(header)?;
        let keys = self.own_keys()?;
        let (setup_key, setup_private_key) = keys.setup_key(&decoded.setup_key_id).ok_or(Error::Rejected)?;
        let receive_key = if decoded.receive_key_id == [0u8; 32] { None } else { Some(keys.receive_key(&decoded.receive_key_id).ok_or(Error::Rejected)?) };
        let own_public_key = self.identity()?.1;
        let identity_key_id = signature::identity_key_id(&own_public_key)?;
        let own = Own { device: setup::Device { account_id: self.device.account_id(), device_id: self.device.device_id(), identity_key_id: &identity_key_id }, setup_key, setup_private_key, receive_key };
        let accepted = setup::receive(header, sealed, &own, now, &code.secret[..])?.verify(identity_public_key)?;
        if accepted.claims.sender_device_id != from.device_id {
            return Err(Error::Rejected);
        }
        let accept_transcript = accepted.transcript;
        self.device.accept_setup(from, &accepted, now)?;
        let (received, _) = self.device.receive_detached(from, answer, &keys, now)?;
        if received.payload_type != PAYLOAD_CONTROL || Control::decode(&received.data)? != (Control::LinkAccept { offer_transcript: *offer_transcript }) {
            return Err(Error::Rejected);
        }
        Ok(linking::digits(offer_transcript, &accept_transcript))
    }

    /// On the active device, once the answer of the new device has been checked: adds the
    /// new device to the account and sends it the history key and the contacts the user has
    /// verified. Returns the entry to publish and the packets for the new device, in order.
    pub fn link_finish(&mut self, new: &Peer, identity_public_key: &[u8], now: u64) -> Result<(Published, Vec<Vec<u8>>)> {
        let entry = self.add_device(new.device_id, identity_public_key, now)?;
        let transfer = self.device.history()?.device_transfer()?;
        let mut packets = vec![self.device.send_detached(new, PAYLOAD_HISTORY_KEY, &transfer, None)?.0];
        // The new device also learns whom the user has verified, so that nobody has to be
        // verified again because a device was added.
        let marks = self.marks()?;
        for chunk in marks.chunks(MARKS_PER_PACKET) {
            packets.push(self.device.send_detached(new, PAYLOAD_CONTROL, &Control::Verified(chunk.to_vec()).encode(), None)?.0);
        }
        Ok((entry, packets))
    }

    // History (section 10.3)

    /// Whether the history key is due for rotation.
    pub fn history_rotation_due(&self, now: u64) -> Result<bool> {
        let last = self.device.record(HISTORY_ROTATED, b"")?.and_then(|record| record[..].try_into().ok().map(u64::from_be_bytes));
        Ok(last.is_none_or(|last| now.saturating_sub(last) >= HISTORY_ROTATION))
    }

    /// Starts a rotation: the new key goes to every other device of the account that this
    /// one has a session with. The service is then asked to move the account, with the
    /// check value and the link.
    pub fn rotate_history(&mut self) -> Result<HistoryRotation> {
        self.may_send()?;
        let mut keyring = self.device.history()?;
        let new_key: [u8; 32] = self.device.random();
        let rotation = keyring.rotate(Zeroizing::new(new_key), &self.device.random(), &self.device.random())?;
        self.device.set_history(&keyring)?;
        let mut packets = Vec::new();
        for peer in self.recipients(&[self.device.account_id().to_vec()])? {
            if self.device.has_session(&peer)? {
                let (packet, _) = self.device.send_detached(&peer, PAYLOAD_HISTORY_KEY, &rotation.transfer, None)?;
                packets.push((peer, packet));
            }
        }
        Ok(HistoryRotation { packets, new_epoch: rotation.new_epoch, check: rotation.check, link: rotation.link })
    }

    /// The service reports the account's history epoch and check value.
    pub fn confirm_history(&mut self, epoch: u32, check: &[u8; 32], now: u64) -> Result<u64> {
        let mut keyring = self.device.history()?;
        let before = keyring.current_epoch();
        keyring.confirm(epoch, check)?;
        self.device.set_history(&keyring)?;
        let mut batch = Batch::new();
        if keyring.current_epoch() != before {
            batch.put(HISTORY_ROTATED, b"", &now.to_be_bytes());
        }
        self.device.write(batch)
    }

    // Verification between users (section 6.5)

    /// The first entry of the era held for an account, with the era.
    fn origin(&self, account_id: &[u8]) -> Result<(u32, [u8; 64])> {
        let listed = self.listed(account_id)?.ok_or(Error::State)?;
        Ok((listed.list.era, listed.list.genesis))
    }

    /// The sixty digits both users see for each other. They depend only on the first entry
    /// of each account's device list, so they stay the same when either adds, removes or
    /// renews a device, and change when either starts from zero.
    pub fn verification_digits(&self, account_id: &[u8]) -> Result<String> {
        let own = self.origin(self.device.account_id())?.1;
        let theirs = self.origin(account_id)?.1;
        Ok(crate::devices::verification_code(&own, &theirs))
    }

    /// The code to show a contact for scanning: this account and the first entry of its
    /// device list, and the first entry this device holds for the contact.
    pub fn verification_code(&self, account_id: &[u8]) -> Result<Vec<u8>> {
        let (own_era, own) = self.origin(self.device.account_id())?;
        let (their_era, theirs) = self.origin(account_id)?;
        let mut out = vec![VERIFICATION_CODE_TYPE, 1];
        out.extend_from_slice(&vec(self.device.account_id()));
        out.extend_from_slice(&own_era.to_be_bytes());
        out.extend_from_slice(&own);
        out.extend_from_slice(&vec(account_id));
        out.extend_from_slice(&their_era.to_be_bytes());
        out.extend_from_slice(&theirs);
        Ok(out)
    }

    /// Checks the code scanned from a contact's screen and marks that contact as verified.
    /// The code says what the contact's device holds for both accounts; both must be what
    /// this device holds. A difference means someone is shown another device list: it
    /// raises an alert and returns `Rejected`. Returns the contact's account and packets
    /// that carry the mark to the other devices of this account.
    pub fn verify_scanned(&mut self, code: &[u8]) -> Result<(Vec<u8>, Vec<crate::device::Addressed>)> {
        let mut reader = Reader::new(code);
        if reader.u8()? != VERIFICATION_CODE_TYPE || reader.u8()? != 1 {
            return Err(Error::Input);
        }
        let their_account = reader.vec(16, 64)?.to_vec();
        let their_era = reader.u32()?;
        let their_origin: [u8; 64] = reader.array()?;
        let about_account = reader.vec(16, 64)?;
        let about_era = reader.u32()?;
        let about_origin: [u8; 64] = reader.array()?;
        reader.finish()?;
        if about_account != self.device.account_id() || their_account == self.device.account_id() {
            // A code made for someone else, or this user's own.
            return Err(Error::Input);
        }
        let held = self.origin(&their_account)?;
        let own = self.origin(self.device.account_id())?;
        if held != (their_era, their_origin) || own != (about_era, about_origin) {
            self.alert(&[&b"verification failed for "[..], &their_account].concat())?;
            return Err(Error::Rejected);
        }
        let packets = self.set_verified(&their_account, true)?;
        Ok((their_account, packets))
    }

    /// Marks a contact as verified after the user compared the sixty digits, or removes
    /// the mark. The mark is tied to the first entry held now. Returns packets that carry
    /// it to the other devices of this account.
    pub fn set_verified(&mut self, account_id: &[u8], verified: bool) -> Result<Vec<crate::device::Addressed>> {
        let (era, origin) = self.origin(account_id)?;
        let mark = Mark { account_id: account_id.to_vec(), era, origin, verified };
        self.apply_marks(std::slice::from_ref(&mark))?;
        self.share_marks(&[mark])
    }

    fn apply_marks(&mut self, marks: &[Mark]) -> Result<u64> {
        let mut batch = Batch::new();
        for mark in marks {
            if mark.verified {
                let mut record = mark.era.to_be_bytes().to_vec();
                record.extend_from_slice(&mark.origin);
                batch.put(VERIFIED, &mark.account_id, &record);
            } else {
                batch.delete(VERIFIED, &mark.account_id);
            }
        }
        self.device.write(batch)
    }

    /// Every contact marked as verified on this device.
    fn marks(&self) -> Result<Vec<Mark>> {
        let mut marks = Vec::new();
        for (account_id, record) in self.device.records(VERIFIED)? {
            let mut reader = Reader::new(&record);
            marks.push(Mark { account_id, era: reader.u32()?, origin: reader.array()?, verified: true });
        }
        Ok(marks)
    }

    /// Packets with these marks for the other devices of the account that this one has a
    /// session with. A device that cannot send now sends nothing; the marks stay local.
    fn share_marks(&mut self, marks: &[Mark]) -> Result<Vec<crate::device::Addressed>> {
        let mut packets = Vec::new();
        if self.may_send().is_err() || self.device.restored() {
            return Ok(packets);
        }
        for peer in self.recipients(&[self.device.account_id().to_vec()])? {
            if self.device.has_session(&peer)? {
                for chunk in marks.chunks(MARKS_PER_PACKET) {
                    let (packet, _) = self.device.send_detached(&peer, PAYLOAD_CONTROL, &Control::Verified(chunk.to_vec()).encode(), None)?;
                    packets.push((peer.clone(), packet));
                }
            }
        }
        Ok(packets)
    }

    /// The verified contacts as bytes, for the application to keep where the user's other
    /// clients can read them, such as the private vault.
    pub fn export_verified(&self) -> Result<Vec<u8>> {
        Ok(linking::encode_marks(&self.marks()?))
    }

    /// Takes verified contacts that the user's own storage holds. They must come from a
    /// place only the user can write: the core cannot check who made them.
    pub fn import_verified(&mut self, marks: &[u8]) -> Result<u64> {
        let marks = linking::decode_marks(marks)?;
        self.apply_marks(&marks)
    }

    /// Since when the account has the keys it has now: the time its device list began.
    pub fn keys_since(&self, account_id: &[u8]) -> Result<u64> {
        Ok(self.listed(account_id)?.ok_or(Error::State)?.list.started)
    }

    // Emptying the account (section 11.4)

    /// On the device that empties the account, or the first one online after it was emptied
    /// elsewhere: a new history key with no way back to the earlier ones. The service is
    /// given the check value and no link.
    pub fn empty_account(&mut self) -> Result<HistoryRotation> {
        let mut rotation = self.rotate_history()?;
        rotation.link = Vec::new();
        Ok(rotation)
    }

    /// On every device, when it learns that the account was emptied and now stands at
    /// `epoch`: erases what it kept about messages, and the history keys from before once
    /// it holds the new one. `Error::Waiting` means the new key has not arrived yet; the
    /// local records are erased all the same, and the call is to be repeated.
    pub fn account_emptied(&mut self, epoch: u32, check: &[u8; 32], now: u64) -> Result<u64> {
        self.device.forget_messages()?;
        self.confirm_history(epoch, check, now)?;
        let mut keyring = self.device.history()?;
        keyring.drop_before(epoch);
        self.device.set_history(&keyring)
    }

    /// Whether a contact is verified: it was marked, and its device list still starts with
    /// the entry it started with then. A contact that started from zero is no longer
    /// verified, whatever was marked before.
    pub fn is_verified(&self, account_id: &[u8]) -> Result<bool> {
        let Some(record) = self.device.record(VERIFIED, account_id)? else {
            return Ok(false);
        };
        let Some(listed) = self.listed(account_id)? else {
            return Ok(false);
        };
        let mut current = listed.list.era.to_be_bytes().to_vec();
        current.extend_from_slice(&listed.list.genesis);
        Ok(record[..] == current[..])
    }

    /// After a restore (section 14.1): forgets the sending sessions and returns the devices
    /// to create new ones with. New keys are published by the next `maintenance` call with
    /// a time past the renewal, and the history key must be rotated.
    pub fn recover_from_restore(&mut self) -> Result<Vec<Peer>> {
        let peers = self.device.recover_from_restore()?;
        let mut batch = Batch::new();
        for peer in &peers {
            batch.delete(STATE_SENT, &crate::encoding::frame(&[&peer.account_id, &peer.device_id]));
        }
        if !batch.is_empty() {
            self.device.write(batch)?;
        }
        Ok(peers)
    }
}
