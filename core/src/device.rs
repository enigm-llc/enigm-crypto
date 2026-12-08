//! A device: sessions, messages and history over the encrypted store.
//!
//! Every operation that changes state writes all of it in one batch and returns the store's
//! new generation with what it produced. The application notes that number outside the store
//! before it lets anything leave the device (section 14.1).
//!
//! Device lists, published keys and policy are checked by the caller for now.

use zeroize::Zeroizing;

use crate::encoding::{frame, Reader};
use crate::history::{Binding, Keyring};
use crate::keys::{ReceiveKey, SetupKey, DEVICE_ID};
use crate::message::{self, Content, ContentKey, Object, Outline, Recipient};
use crate::packet::{Packet, State};
use crate::receiving::{PrivateKeys, Received, Receiver};
use crate::sending::Outgoing as OutgoingPacket;
use crate::sending::{Sender, StepRandomness, STEP_THRESHOLD_MAX, STEP_THRESHOLD_MIN};
use crate::setup;
use crate::store::{Batch, Random, Store};
use crate::{Error, Result};

const SENDER: u8 = 1;
const RECEIVER: u8 = 2;
const RECEIVERS_OF: u8 = 3;
const ACCEPTED_SETUP: u8 = 4;
const KEYRING: u8 = 5;
const MESSAGE: u8 = 6;
const WAITING: u8 = 7;
const WAITING_OF: u8 = 8;

pub const RECEIVING_SESSIONS: usize = 4;
pub const WAITING_PACKETS: usize = 64;
pub const WAITING_LIFETIME: u64 = 7 * 24 * 60 * 60 * 1000;
/// The largest packet kept waiting: what a waiting record can hold.
pub const WAITING_PACKET: usize = 1 << 16;
/// An older receiving session is kept this long after a newer setup was accepted.
pub const REPLACED_SESSION_LIFETIME: u64 = 7 * 24 * 60 * 60 * 1000;
/// Steps a device takes for one outgoing message, oldest epochs first (section 7.4).
pub const STEPS_PER_MESSAGE: usize = 16;

/// Another device, of this account or of another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub account_id: Vec<u8>,
    pub device_id: [u8; DEVICE_ID],
}

impl Peer {
    fn name(&self) -> Vec<u8> {
        frame(&[&self.account_id, &self.device_id])
    }

    fn session(&self, sid: &[u8]) -> Vec<u8> {
        frame(&[&self.account_id, &self.device_id, &sid[..8]])
    }
}

pub struct Device {
    store: Store,
    account_id: Vec<u8>,
    device_id: [u8; DEVICE_ID],
    random: Random,
}

/// A message ready to upload.
pub struct Outgoing {
    pub object: Object,
    /// One packet per recipient that has a session, in the order given.
    pub packets: Vec<Addressed>,
    /// Recipients without a session yet. Their packets follow once sessions exist.
    pub missing: Vec<Peer>,
    /// The capsule of this account, unless the message is not kept.
    pub capsule: Option<[u8; 64]>,
    pub generation: u64,
}

/// A packet of a message that has been opened.
pub struct Incoming {
    pub content_key: ContentKey,
    /// To acknowledge the packet with, unless the message is not kept.
    pub capsule: Option<[u8; 64]>,
    /// False if this message had been processed before and is only acknowledged again.
    pub new: bool,
    pub generation: u64,
}

/// A packet with the device it is for.
pub type Addressed = (Peer, Vec<u8>);

/// A waiting packet that opened: its conversation, its message and the result.
pub type Retried = (Vec<u8>, [u8; 16], Incoming);

/// What the service says about a packet it delivers.
pub struct Delivery<'a> {
    pub from: &'a Peer,
    pub conversation_id: &'a [u8],
    pub message_id: &'a [u8; 16],
    pub content_hash: &'a [u8; 64],
    pub packet: &'a [u8],
}

fn message_name(conversation_id: &[u8], message_id: &[u8; 16], from: &Peer) -> Vec<u8> {
    frame(&[conversation_id, message_id, &from.account_id, &from.device_id])
}

impl Device {
    pub fn open(store: Store, account_id: &[u8], device_id: &[u8; DEVICE_ID], random: Random) -> Self {
        Self { store, account_id: account_id.to_vec(), device_id: *device_id, random }
    }

    pub fn generation(&self) -> u64 {
        self.store.generation()
    }

    /// True if the store is older than the application's record of it.
    pub fn restored(&self) -> bool {
        self.store.restored()
    }

    fn sendable(&self) -> Result<()> {
        if self.store.restored() {
            Err(Error::State)
        } else {
            Ok(())
        }
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        (self.random)(&mut out);
        out
    }

    fn threshold(&mut self) -> u32 {
        let span = STEP_THRESHOLD_MAX - STEP_THRESHOLD_MIN + 1;
        loop {
            let byte = u32::from(self.bytes::<1>()[0]);
            if byte < 256 - 256 % span {
                return STEP_THRESHOLD_MIN + byte % span;
            }
        }
    }

    /// After a restore: forgets every sending session and returns the peers they led to.
    /// The caller creates new sessions, publishes new keys and rotates the history key.
    pub fn recover_from_restore(&mut self) -> Result<Vec<Peer>> {
        let mut batch = Batch::new();
        let mut peers = Vec::new();
        for (name, _) in self.store.list(SENDER)? {
            let mut reader = Reader::new(&name);
            peers.push(Peer { account_id: reader.vec(0, 64)?.to_vec(), device_id: reader.vec(DEVICE_ID, DEVICE_ID)?.try_into().map_err(|_| Error::Input)? });
            batch.delete(SENDER, &name);
        }
        self.store.commit(batch)?;
        self.store.restore_handled();
        Ok(peers)
    }

    // History

    pub fn set_history(&mut self, keyring: &Keyring) -> Result<u64> {
        let mut batch = Batch::new();
        batch.put(KEYRING, b"", &keyring.encode());
        self.store.commit(batch)
    }

    pub fn history(&self) -> Result<Keyring> {
        let record = self.store.get(KEYRING, b"")?.ok_or(Error::State)?;
        Keyring::decode(&self.account_id, &record)
    }

    // Sending

    /// Stores the sending session a setup created.
    pub fn add_session(&mut self, peer: &Peer, sent: setup::Sent, receive_key_id: [u8; 32], now: u64) -> Result<u64> {
        self.sendable()?;
        let threshold = self.threshold();
        let sender = Sender::new(sent, receive_key_id, now, threshold)?;
        let mut batch = Batch::new();
        batch.put(SENDER, &peer.name(), &sender.encode());
        self.store.commit(batch)
    }

    fn sender(&self, peer: &Peer) -> Result<Option<Sender>> {
        self.store.get(SENDER, &peer.name())?.map(|record| Sender::decode(&record)).transpose()
    }

    pub fn has_session(&self, peer: &Peer) -> Result<bool> {
        Ok(self.sender(peer)?.is_some())
    }

    /// The service accepted a packet of `epoch` for this peer.
    pub fn accepted(&mut self, peer: &Peer, epoch: u32) -> Result<u64> {
        let mut sender = self.sender(peer)?.ok_or(Error::State)?;
        sender.accepted(epoch);
        let mut batch = Batch::new();
        batch.put(SENDER, &peer.name(), &sender.encode());
        self.store.commit(batch)
    }

    /// Whether a step is due on the session to `peer`, given its current receive key.
    pub fn step_due(&self, peer: &Peer, receive_key_id: &[u8; 32], now: u64) -> Result<bool> {
        Ok(self.sender(peer)?.is_some_and(|sender| sender.setup.is_none() && sender.step.is_none() && sender.step_due(receive_key_id, now)))
    }

    /// Takes a step on the session to `peer`. The step travels with the next packets.
    pub fn step(&mut self, peer: &Peer, receive_key: &ReceiveKey, deep: Option<&SetupKey>, now: u64) -> Result<u64> {
        self.sendable()?;
        let mut sender = self.sender(peer)?.ok_or(Error::State)?;
        let randomness = StepRandomness { ephemeral: Zeroizing::new(self.bytes()), ml_kem: Zeroizing::new(self.bytes()), frodo: Zeroizing::new(self.bytes()) };
        let threshold = self.threshold();
        sender.step(receive_key, deep, &randomness, now, threshold)?;
        let mut batch = Batch::new();
        batch.put(SENDER, &peer.name(), &sender.encode());
        self.store.commit(batch)
    }

    /// Encrypts a message and builds a packet for every recipient that has a session. All
    /// session changes and the content key are written before this returns.
    pub fn send(&mut self, conversation_id: &[u8], retention: u8, content: &Content, recipients: &[Peer], states: &[(Peer, State)]) -> Result<Outgoing> {
        self.sendable()?;
        if recipients.len() > message::RECIPIENTS_MAX {
            return Err(Error::Input);
        }
        let outline = Outline { conversation_id: conversation_id.to_vec(), message_id: self.bytes(), sender_account_id: self.account_id.clone(), sender_device_id: self.device_id, retention };
        let content_key = Zeroizing::new(self.bytes::<32>());
        let object = message::seal(&outline, content, &content_key, &self.bytes())?;

        let mut senders = Vec::new();
        let mut missing = Vec::new();
        for peer in recipients {
            match self.sender(peer)? {
                Some(sender) => senders.push((peer.clone(), sender, self.bytes::<12>())),
                None => missing.push(peer.clone()),
            }
        }
        let mut targets: Vec<_> = senders.iter_mut().map(|(peer, sender, nonce)| Recipient { sender, device_id: &peer.device_id, state: states.iter().find(|(other, _)| other == &*peer).map(|(_, state)| state), nonce: *nonce }).collect();
        let packets = message::packets(&object, retention, &content_key, &mut targets)?;

        let mut batch = Batch::new();
        for (peer, sender, _) in &senders {
            batch.put(SENDER, &peer.name(), &sender.encode());
        }
        let own = Peer { account_id: self.account_id.clone(), device_id: self.device_id };
        let capsule = self.remember(&mut batch, &outline, &own, &content_key, &object.content_hash)?;
        let generation = self.store.commit(batch)?;
        let packets = senders.into_iter().map(|(peer, ..)| peer).zip(packets).collect();
        Ok(Outgoing { object, packets, missing, capsule, generation })
    }

    /// Packets of a message already sent, for recipients whose sessions exist now.
    pub fn send_remaining(&mut self, conversation_id: &[u8], message_id: &[u8; 16], recipients: &[Peer]) -> Result<(Vec<Addressed>, u64)> {
        self.sendable()?;
        let own = Peer { account_id: self.account_id.clone(), device_id: self.device_id };
        let record = self.store.get(MESSAGE, &message_name(conversation_id, message_id, &own))?.ok_or(Error::State)?;
        let stored = Stored::decode(&record)?;
        let mut batch = Batch::new();
        let mut packets = Vec::new();
        for peer in recipients {
            let mut sender = self.sender(peer)?.ok_or(Error::State)?;
            let nonce = self.bytes();
            let object = Object { bytes: Vec::new(), content_hash: stored.content_hash };
            let mut target = [Recipient { sender: &mut sender, device_id: &peer.device_id, state: None, nonce }];
            let mut built = message::packets(&object, stored.retention, &stored.key, &mut target)?;
            batch.put(SENDER, &peer.name(), &sender.encode());
            packets.push((peer.clone(), built.remove(0)));
        }
        let generation = self.store.commit(batch)?;
        Ok((packets, generation))
    }

    /// Records a message and, if it is kept, makes its capsule.
    fn remember(&mut self, batch: &mut Batch, outline: &Outline, from: &Peer, content_key: &[u8; 32], content_hash: &[u8; 64]) -> Result<Option<[u8; 64]>> {
        let capsule = if outline.retention == message::KEPT {
            let nonce = self.bytes();
            let binding = Binding {
                account_id: &self.account_id,
                conversation_id: &outline.conversation_id,
                message_id: &outline.message_id,
                sender_account_id: &from.account_id,
                sender_device_id: &from.device_id,
                content_hash,
            };
            // A device that does not hold a history key yet keeps the content key and makes
            // the capsule later (section 10.2).
            match self.history() {
                Ok(keyring) => Some(keyring.wrap(content_key, &binding, &nonce)?),
                Err(Error::State) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let stored = Stored { retention: outline.retention, key: Zeroizing::new(*content_key), content_hash: *content_hash, capsule };
        batch.put(MESSAGE, &message_name(&outline.conversation_id, &outline.message_id, from), &stored.encode());
        Ok(capsule)
    }

    /// The capsule of a kept message that was processed before this device had a history
    /// key. Returns `None` if the message is not kept.
    pub fn late_capsule(&mut self, conversation_id: &[u8], message_id: &[u8; 16], from: &Peer) -> Result<Option<[u8; 64]>> {
        let name = message_name(conversation_id, message_id, from);
        let record = self.store.get(MESSAGE, &name)?.ok_or(Error::State)?;
        let mut stored = Stored::decode(&record)?;
        if stored.retention != message::KEPT || stored.capsule.is_some() {
            return Ok(stored.capsule);
        }
        let nonce = self.bytes();
        let binding = Binding { account_id: &self.account_id, conversation_id, message_id, sender_account_id: &from.account_id, sender_device_id: &from.device_id, content_hash: &stored.content_hash };
        stored.capsule = Some(self.history()?.wrap(&stored.key, &binding, &nonce)?);
        let mut batch = Batch::new();
        batch.put(MESSAGE, &name, &stored.encode());
        self.store.commit(batch)?;
        Ok(stored.capsule)
    }

    /// Erases the local record of a message once its content has been shown and its capsule
    /// acknowledged, or once it has expired.
    pub fn forget(&mut self, conversation_id: &[u8], message_id: &[u8; 16], from: &Peer) -> Result<u64> {
        let mut batch = Batch::new();
        batch.delete(MESSAGE, &message_name(conversation_id, message_id, from));
        self.store.commit(batch)
    }

    /// A packet that belongs to no message: a control payload, a history key, or nothing
    /// but a step.
    pub fn send_detached(&mut self, peer: &Peer, payload_type: u8, data: &[u8], state: Option<&State>) -> Result<(Vec<u8>, u64)> {
        self.sendable()?;
        let mut sender = self.sender(peer)?.ok_or(Error::State)?;
        let nonce = self.bytes();
        let packet = sender.packet(&OutgoingPacket { content_hash: None, recipient_device_id: &peer.device_id, state, payload_type, data, nonce })?;
        let mut batch = Batch::new();
        batch.put(SENDER, &peer.name(), &sender.encode());
        Ok((packet, self.store.commit(batch)?))
    }

    /// Opens a packet that the service delivered on its own.
    pub fn receive_detached(&mut self, from: &Peer, packet: &[u8], keys: &dyn PrivateKeys, now: u64) -> Result<(Received, u64)> {
        let packet = Packet::decode(packet)?;
        let session = from.session(&packet.sid);
        let record = self.store.get(RECEIVER, &session)?.ok_or(Error::Waiting)?;
        let mut receiver = Receiver::decode(&record)?;
        let received = receiver.receive(&packet, None, &self.device_id, keys, now)?;
        let mut batch = Batch::new();
        crate::client::stage_packet_state(self, &mut batch, from, received.state.as_ref())?;
        batch.put(RECEIVER, &session, &receiver.encode());
        Ok((received, self.store.commit(batch)?))
    }

    /// Peers this device has a sending session to, with the epoch, the time the epoch began
    /// and whether a setup or step is still waiting for the service.
    pub fn sessions(&self) -> Result<Vec<(Peer, u32, u64, bool)>> {
        let mut out = Vec::new();
        for (name, record) in self.store.list(SENDER)? {
            let mut reader = Reader::new(&name);
            let peer = Peer { account_id: reader.vec(0, 64)?.to_vec(), device_id: reader.vec(DEVICE_ID, DEVICE_ID)?.try_into().map_err(|_| Error::Input)? };
            let sender = Sender::decode(&record)?;
            out.push((peer, sender.epoch, sender.epoch_started, sender.setup.is_some() || sender.step.is_some()));
        }
        Ok(out)
    }

    /// Whether a receiving session with this identifier exists for the peer.
    pub fn has_receiver(&self, peer: &Peer, sid: &[u8]) -> Result<bool> {
        if sid.len() < 8 {
            return Err(Error::Input);
        }
        Ok(self.store.get(RECEIVER, &peer.session(sid))?.is_some())
    }

    /// Forgets the session that sends to a device.
    pub fn drop_sender(&mut self, peer: &Peer) -> Result<u64> {
        let mut batch = Batch::new();
        batch.delete(SENDER, &peer.name());
        self.store.commit(batch)
    }

    /// Forgets the sessions with a device: the one that sends to it and those that receive
    /// from it.
    pub fn drop_peer(&mut self, peer: &Peer) -> Result<u64> {
        let mut batch = Batch::new();
        batch.delete(SENDER, &peer.name());
        let sessions = Sessions::decode(self.store.get(RECEIVERS_OF, &peer.name())?.as_deref().map(|record| &record[..]))?;
        for (sid, _) in &sessions.0 {
            batch.delete(RECEIVER, &peer.session(sid));
        }
        batch.delete(RECEIVERS_OF, &peer.name());
        // Packets wait under sessions that were never set up as well.
        for (sid, _) in WaitingOf::decode(self.store.get(WAITING_OF, &peer.name())?.as_deref().map(|record| &record[..]))?.0 {
            batch.delete(WAITING, &peer.session(&sid));
        }
        batch.delete(WAITING_OF, &peer.name());
        self.store.commit(batch)
    }

    pub fn account_id(&self) -> &[u8] {
        &self.account_id
    }

    pub fn device_id(&self) -> &[u8; DEVICE_ID] {
        &self.device_id
    }

    pub(crate) fn random<const N: usize>(&mut self) -> [u8; N] {
        self.bytes()
    }

    pub(crate) fn record(&self, kind: u8, name: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.store.get(kind, name)
    }

    pub(crate) fn records(&self, kind: u8) -> Result<Vec<crate::store::Record>> {
        self.store.list(kind)
    }

    pub(crate) fn write(&mut self, batch: Batch) -> Result<u64> {
        self.store.commit(batch)
    }

    // Receiving

    /// Section 7.3, steps 7 and 8, for a setup that has been opened and verified.
    pub fn accept_setup(&mut self, peer: &Peer, accepted: &setup::Accepted, now: u64) -> Result<u64> {
        if accepted.claims.sender_account_id != peer.account_id || accepted.claims.sender_device_id != peer.device_id {
            return Err(Error::Rejected);
        }
        if self.store.get(ACCEPTED_SETUP, &accepted.transcript)?.is_some() {
            return Err(Error::Rejected);
        }
        let mut sessions = Sessions::decode(self.store.get(RECEIVERS_OF, &peer.name())?.as_deref().map(|record| &record[..]))?;
        let mut batch = Batch::new();
        sessions.0.push((accepted.sid, now));
        // A session goes when four newer ones exist, or seven days after the setup that
        // replaced it was accepted (section 7.8).
        let mut evicted = Vec::new();
        while sessions.0.len() > 1 && (sessions.0.len() > RECEIVING_SESSIONS || now.saturating_sub(sessions.0[1].1) >= REPLACED_SESSION_LIFETIME) {
            let (sid, _) = sessions.0.remove(0);
            batch.delete(RECEIVER, &peer.session(&sid));
            evicted.push(sid);
        }
        if !evicted.is_empty() {
            let mut index = WaitingOf::decode(self.store.get(WAITING_OF, &peer.name())?.as_deref().map(|record| &record[..]))?;
            for sid in &evicted {
                batch.delete(WAITING, &peer.session(sid));
                index.0.retain(|(other, _)| other[..] != sid[..8]);
            }
            index.stage(&mut batch, peer);
        }
        batch.put(RECEIVERS_OF, &peer.name(), &sessions.encode());
        batch.put(RECEIVER, &peer.session(&accepted.sid), &Receiver::new(accepted).encode());
        batch.put(ACCEPTED_SETUP, &accepted.transcript, &now.to_be_bytes());
        self.store.commit(batch)
    }

    /// Opens the packet of a message (section 8.3, steps 2 and 3). `Error::Waiting` means
    /// the packet has been kept and will be tried again by `retry`.
    pub fn receive(&mut self, delivery: &Delivery, keys: &dyn PrivateKeys, now: u64) -> Result<Incoming> {
        self.receive_at(delivery, keys, now, now)
    }

    /// `arrived` is when the packet first reached this device: a packet tried again keeps
    /// its age, so that it expires when it would have.
    fn receive_at(&mut self, delivery: &Delivery, keys: &dyn PrivateKeys, now: u64, arrived: u64) -> Result<Incoming> {
        let name = message_name(delivery.conversation_id, delivery.message_id, delivery.from);
        if let Some(record) = self.store.get(MESSAGE, &name)? {
            let stored = Stored::decode(&record)?;
            if stored.content_hash != *delivery.content_hash {
                return Err(Error::Rejected);
            }
            let content_key = ContentKey { retention: stored.retention, key: stored.key, content_hash: stored.content_hash, state: None };
            return Ok(Incoming { content_key, capsule: stored.capsule, new: false, generation: self.store.generation() });
        }
        let packet = Packet::decode(delivery.packet)?;
        let session = delivery.from.session(&packet.sid);
        let Some(record) = self.store.get(RECEIVER, &session)? else {
            return self.wait(&packet.sid, delivery, now, arrived);
        };
        let mut receiver = Receiver::decode(&record)?;
        let content_key = match message::receive_key(&mut receiver, &packet, delivery.content_hash, &self.device_id, keys, now) {
            Err(Error::Waiting) => return self.wait(&packet.sid, delivery, now, arrived),
            other => other?,
        };
        let outline = Outline {
            conversation_id: delivery.conversation_id.to_vec(),
            message_id: *delivery.message_id,
            sender_account_id: delivery.from.account_id.clone(),
            sender_device_id: delivery.from.device_id,
            retention: content_key.retention,
        };
        let mut batch = Batch::new();
        crate::client::stage_packet_state(self, &mut batch, delivery.from, content_key.state.as_ref())?;
        batch.put(RECEIVER, &session, &receiver.encode());
        let capsule = self.remember(&mut batch, &outline, delivery.from, &content_key.key, delivery.content_hash)?;
        let generation = self.store.commit(batch)?;
        Ok(Incoming { content_key, capsule, new: true, generation })
    }

    /// A packet of a message that was deleted before this device received it
    /// (section 8.5). The session moves forward; the key is discarded and nothing is kept.
    pub fn receive_deleted(&mut self, from: &Peer, content_hash: &[u8; 64], packet: &[u8], keys: &dyn PrivateKeys, now: u64) -> Result<u64> {
        Ok(self.receive_deleted_state(from, content_hash, packet, keys, now)?.0)
    }

    pub(crate) fn receive_deleted_state(&mut self, from: &Peer, content_hash: &[u8; 64], packet: &[u8], keys: &dyn PrivateKeys, now: u64) -> Result<(u64, Option<State>)> {
        let packet = Packet::decode(packet)?;
        let session = from.session(&packet.sid);
        let record = self.store.get(RECEIVER, &session)?.ok_or(Error::Waiting)?;
        let mut receiver = Receiver::decode(&record)?;
        let opened = message::receive_key(&mut receiver, &packet, content_hash, &self.device_id, keys, now)?;
        let mut batch = Batch::new();
        crate::client::stage_packet_state(self, &mut batch, from, opened.state.as_ref())?;
        batch.put(RECEIVER, &session, &receiver.encode());
        Ok((self.store.commit(batch)?, opened.state))
    }

    /// Erases what the device keeps about messages: content keys, capsules and packets that
    /// were waiting. Sessions stay.
    pub fn forget_messages(&mut self) -> Result<u64> {
        let mut batch = Batch::new();
        for kind in [MESSAGE, WAITING, WAITING_OF] {
            for (name, _) in self.store.list(kind)? {
                batch.delete(kind, &name);
            }
        }
        if batch.is_empty() {
            return Ok(self.store.generation());
        }
        self.store.commit(batch)
    }

    /// Erases records of accepted setups made before `time`. The caller passes the moment
    /// since which every private key it still holds was created: older setups used keys
    /// that are gone and cannot be accepted again.
    pub fn forget_setups_before(&mut self, time: u64) -> Result<u64> {
        let mut batch = Batch::new();
        for (transcript, record) in self.store.list(ACCEPTED_SETUP)? {
            if record[..].try_into().ok().map(u64::from_be_bytes).is_some_and(|accepted| accepted < time) {
                batch.delete(ACCEPTED_SETUP, &transcript);
            }
        }
        if batch.is_empty() {
            return Ok(self.store.generation());
        }
        self.store.commit(batch)
    }

    /// Keeps a packet that cannot be opened yet. A sender device has packets waiting in at
    /// most `RECEIVING_SESSIONS` sessions, each with at most `WAITING_PACKETS`, so that
    /// packets for sessions it invents cannot fill the store (sections 7.7 and 7.8).
    fn wait(&mut self, sid: &[u8; 8], delivery: &Delivery, now: u64, arrived: u64) -> Result<Incoming> {
        if delivery.packet.len() > WAITING_PACKET || now.saturating_sub(arrived) >= WAITING_LIFETIME {
            return Err(Error::Rejected);
        }
        let from = delivery.from;
        let session = from.session(sid);
        let mut index = WaitingOf::decode(self.store.get(WAITING_OF, &from.name())?.as_deref().map(|record| &record[..]))?;
        let mut batch = Batch::new();
        // A session whose newest packet has expired goes, with its packets.
        index.0.retain(|(other, newest)| {
            let live = now.saturating_sub(*newest) < WAITING_LIFETIME;
            if !live {
                batch.delete(WAITING, &from.session(other));
            }
            live
        });
        let known = index.0.iter().any(|(other, _)| other == sid);
        let mut waiting = if known { Waiting::decode(self.store.get(WAITING, &session)?.as_deref().map(|record| &record[..]))? } else { Waiting(Vec::new()) };
        waiting.0.retain(|entry| now.saturating_sub(entry.stored_at) < WAITING_LIFETIME);
        if waiting.0.iter().any(|entry| entry.packet == delivery.packet) {
            return Err(Error::Waiting);
        }
        if !known && index.0.len() >= RECEIVING_SESSIONS || waiting.0.len() >= WAITING_PACKETS {
            return Err(Error::Rejected);
        }
        waiting.0.push(Held { stored_at: arrived, conversation_id: delivery.conversation_id.to_vec(), message_id: *delivery.message_id, content_hash: *delivery.content_hash, packet: delivery.packet.to_vec() });
        let newest = index.0.iter().filter(|(other, _)| other == sid).map(|(_, newest)| *newest).max().unwrap_or(arrived).max(arrived);
        index.0.retain(|(other, _)| other != sid);
        index.0.push((*sid, newest));
        batch.put(WAITING, &session, &waiting.encode());
        index.stage(&mut batch, from);
        self.store.commit(batch)?;
        Err(Error::Waiting)
    }

    /// Keeps a packet that cannot be processed yet, under the limits of packets that wait.
    /// `arrived` is when it first reached this device. A packet without a conversation is a
    /// detached one, or the packet of a deleted message when it is not detached.
    pub fn hold(&mut self, delivery: &Delivery, now: u64, arrived: u64) -> Result<Incoming> {
        let packet = Packet::decode(delivery.packet)?;
        self.wait(&packet.sid, delivery, now, arrived)
    }

    /// Sessions of a peer with packets kept waiting that have not expired, by the first eight
    /// bytes of their identifier. The application retries them when the peer sends again,
    /// after a restart as well.
    pub fn waiting_sessions(&self, from: &Peer, now: u64) -> Result<Vec<[u8; 8]>> {
        let index = WaitingOf::decode(self.store.get(WAITING_OF, &from.name())?.as_deref().map(|record| &record[..]))?;
        Ok(index.0.into_iter().filter(|(_, newest)| now.saturating_sub(*newest) < WAITING_LIFETIME).map(|(sid, _)| sid).collect())
    }

    /// Takes a packet out of those kept for a session.
    pub fn take_waiting(&mut self, from: &Peer, sid: &[u8], packet: &[u8]) -> Result<u64> {
        if sid.len() < 8 {
            return Err(Error::Input);
        }
        let session = from.session(sid);
        let mut rest = Waiting::decode(self.store.get(WAITING, &session)?.as_deref().map(|record| &record[..]))?;
        rest.0.retain(|entry| entry.packet != packet);
        let mut batch = Batch::new();
        if rest.0.is_empty() {
            batch.delete(WAITING, &session);
            let mut index = WaitingOf::decode(self.store.get(WAITING_OF, &from.name())?.as_deref().map(|record| &record[..]))?;
            index.0.retain(|(other, _)| other[..] != sid[..8]);
            index.stage(&mut batch, from);
        } else {
            batch.put(WAITING, &session, &rest.encode());
        }
        self.store.commit(batch)
    }

    /// Packets kept for a session that belong to no message: detached packets and packets
    /// of deleted messages, oldest first. The client processes them.
    pub fn waiting_without_message(&self, from: &Peer, sid: &[u8]) -> Result<Vec<Kept>> {
        if sid.len() < 8 {
            return Err(Error::Input);
        }
        let waiting = Waiting::decode(self.store.get(WAITING, &from.session(sid))?.as_deref().map(|record| &record[..]))?;
        Ok(waiting
            .0
            .into_iter()
            .filter(|held| held.conversation_id.is_empty())
            .map(|held| Kept { detached: Packet::decode(&held.packet).is_ok_and(|packet| packet.detached), content_hash: held.content_hash, stored_at: held.stored_at, packet: held.packet })
            .collect())
    }

    /// Packets kept for a session that carry its setup.
    pub fn waiting_setups(&self, from: &Peer, sid: &[u8]) -> Result<Vec<Vec<u8>>> {
        if sid.len() < 8 {
            return Err(Error::Input);
        }
        let waiting = Waiting::decode(self.store.get(WAITING, &from.session(sid))?.as_deref().map(|record| &record[..]))?;
        Ok(waiting.0.into_iter().map(|held| held.packet).filter(|packet| Packet::decode(packet).is_ok_and(|packet| packet.setup.is_some())).collect())
    }

    /// Tries the packets kept for a peer again, after a setup or another packet arrived.
    /// Returns what opened, with the message each belongs to.
    pub fn retry(&mut self, from: &Peer, sid: &[u8], keys: &dyn PrivateKeys, now: u64) -> Result<Vec<Retried>> {
        if sid.len() < 8 {
            return Err(Error::Input);
        }
        let session = from.session(sid);
        let mut opened = Vec::new();
        loop {
            let waiting = Waiting::decode(self.store.get(WAITING, &session)?.as_deref().map(|record| &record[..]))?;
            let mut progress = false;
            for held in &waiting.0 {
                // Detached packets and those of deleted messages are tried by the client, which
                // acts on what they carry.
                if held.conversation_id.is_empty() {
                    continue;
                }
                // Take the packet out first, so that a packet that waits again is stored once.
                self.take_waiting(from, sid, &held.packet)?;
                let delivery = Delivery { from, conversation_id: &held.conversation_id, message_id: &held.message_id, content_hash: &held.content_hash, packet: &held.packet };
                match self.receive_at(&delivery, keys, now, held.stored_at) {
                    Ok(incoming) => {
                        // A packet that arrived again and opened meanwhile is not news.
                        if incoming.new {
                            opened.push((held.conversation_id.clone(), held.message_id, incoming));
                        }
                        progress = true;
                    }
                    Err(Error::Waiting) => {}
                    Err(_) => progress = true,
                }
            }
            if !progress {
                return Ok(opened);
            }
        }
    }

    /// Opens an object with the key its packet brought (section 8.3, steps 5 to 7).
    pub fn read(&self, object: &[u8], conversation_id: &[u8], message_id: &[u8; 16], from: &Peer) -> Result<Content> {
        let record = self.store.get(MESSAGE, &message_name(conversation_id, message_id, from))?.ok_or(Error::State)?;
        let stored = Stored::decode(&record)?;
        let outline = Outline { conversation_id: conversation_id.to_vec(), message_id: *message_id, sender_account_id: from.account_id.clone(), sender_device_id: from.device_id, retention: stored.retention };
        let content_key = ContentKey { retention: stored.retention, key: stored.key, content_hash: stored.content_hash, state: None };
        message::open(object, &outline, &content_key)
    }

    /// Opens an object from history with its capsule (section 10.2). The sender is read from
    /// the object, which the capsule is bound to.
    pub fn read_history(&self, object: &[u8], capsule: &[u8; 64], conversation_id: &[u8], message_id: &[u8; 16], from: &Peer) -> Result<Content> {
        let outline = Outline { conversation_id: conversation_id.to_vec(), message_id: *message_id, sender_account_id: from.account_id.clone(), sender_device_id: from.device_id, retention: message::KEPT };
        let content_hash = message::content_hash_of(object)?;
        let binding = Binding { account_id: &self.account_id, conversation_id, message_id, sender_account_id: &from.account_id, sender_device_id: &from.device_id, content_hash: &content_hash };
        let key = self.history()?.unwrap(capsule, &binding)?;
        message::open(object, &outline, &ContentKey { retention: message::KEPT, key, content_hash, state: None })
    }
}

/// What the device keeps about a message until it is forgotten.
struct Stored {
    retention: u8,
    key: Zeroizing<[u8; 32]>,
    content_hash: [u8; 64],
    capsule: Option<[u8; 64]>,
}

impl Stored {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![self.retention]);
        out.extend_from_slice(&self.key[..]);
        out.extend_from_slice(&self.content_hash);
        if let Some(capsule) = &self.capsule {
            out.extend_from_slice(capsule);
        }
        out
    }

    fn decode(record: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(record);
        let retention = reader.u8()?;
        let key = Zeroizing::new(reader.array()?);
        let content_hash = reader.array()?;
        let capsule = if reader.remaining() == 0 { None } else { Some(reader.array()?) };
        reader.finish()?;
        Ok(Self { retention, key, content_hash, capsule })
    }
}

/// Receiving sessions of one peer, oldest first, with the time each was accepted.
struct Sessions(Vec<([u8; 16], u64)>);

impl Sessions {
    fn encode(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(sid, at)| sid.iter().copied().chain(at.to_be_bytes())).collect()
    }

    fn decode(record: Option<&[u8]>) -> Result<Self> {
        let mut reader = Reader::new(record.unwrap_or(&[]));
        let mut out = Vec::new();
        while reader.remaining() > 0 {
            out.push((reader.array()?, reader.u64()?));
        }
        Ok(Self(out))
    }
}

/// A kept packet that belongs to no message.
pub struct Kept {
    pub packet: Vec<u8>,
    /// Zero for a detached packet.
    pub content_hash: [u8; 64],
    /// When the packet first arrived.
    pub stored_at: u64,
    /// A detached packet; otherwise the packet of a deleted message.
    pub detached: bool,
}

/// Sessions of one peer that have packets waiting, with the time the newest arrived.
struct WaitingOf(Vec<([u8; 8], u64)>);

impl WaitingOf {
    fn decode(record: Option<&[u8]>) -> Result<Self> {
        let mut reader = Reader::new(record.unwrap_or(&[]));
        let mut out = Vec::new();
        while reader.remaining() > 0 {
            out.push((reader.array()?, reader.u64()?));
        }
        Ok(Self(out))
    }

    fn stage(&self, batch: &mut Batch, peer: &Peer) {
        if self.0.is_empty() {
            batch.delete(WAITING_OF, &peer.name());
        } else {
            batch.put(WAITING_OF, &peer.name(), &self.0.iter().flat_map(|(sid, at)| sid.iter().copied().chain(at.to_be_bytes())).collect::<Vec<u8>>());
        }
    }
}

struct Held {
    stored_at: u64,
    conversation_id: Vec<u8>,
    message_id: [u8; 16],
    content_hash: [u8; 64],
    packet: Vec<u8>,
}

/// Packets of one session that cannot be opened yet.
struct Waiting(Vec<Held>);

impl Waiting {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for held in &self.0 {
            out.extend_from_slice(&held.stored_at.to_be_bytes());
            out.extend_from_slice(&crate::encoding::vec(&held.conversation_id));
            out.extend_from_slice(&held.message_id);
            out.extend_from_slice(&held.content_hash);
            out.extend_from_slice(&crate::encoding::vec(&held.packet));
        }
        out
    }

    fn decode(record: Option<&[u8]>) -> Result<Self> {
        let mut reader = Reader::new(record.unwrap_or(&[]));
        let mut out = Vec::new();
        while reader.remaining() > 0 {
            out.push(Held {
                stored_at: reader.u64()?,
                conversation_id: reader.vec(0, 64)?.to_vec(),
                message_id: reader.array()?,
                content_hash: reader.array()?,
                packet: reader.vec(0, WAITING_PACKET)?.to_vec(),
            });
        }
        Ok(Self(out))
    }
}
