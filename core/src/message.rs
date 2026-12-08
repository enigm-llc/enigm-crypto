//! Messages (section 8): one object for everyone, one packet per recipient device.
//!
//! The object is encrypted once under a content key. Each recipient device gets that key in a
//! packet of its own session, bound to the hash of the object, which is what tells it that
//! this exact object comes from that sender.

use zeroize::Zeroizing;

use crate::content::{self, MessageHeader};
use crate::encoding::Reader;
use crate::keys::{ACCOUNT_ID_MAX, ACCOUNT_ID_MIN, DEVICE_ID};
use crate::packet::{Packet, State, PAYLOAD_CONTENT_KEY};
use crate::primitives::equal;
use crate::receiving::{PrivateKeys, Receiver};
use crate::sending::{Outgoing, Sender};
use crate::{Error, Result, SUITE};

pub const BODY_MAX: usize = 1 << 20;
pub const RECIPIENTS_MAX: usize = 504;
pub const CONVERSATION_ID_MIN: usize = 16;
pub const CONVERSATION_ID_MAX: usize = 64;
pub const KEPT: u8 = 0;
pub const NOT_KEPT: u8 = 1;

const COMMITMENT: usize = 32;

/// What identifies a message and its sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outline {
    pub conversation_id: Vec<u8>,
    pub message_id: [u8; 16],
    pub sender_account_id: Vec<u8>,
    pub sender_device_id: [u8; DEVICE_ID],
    pub retention: u8,
}

impl Outline {
    fn check(&self) -> Result<()> {
        let conversation = (CONVERSATION_ID_MIN..=CONVERSATION_ID_MAX).contains(&self.conversation_id.len());
        let account = (ACCOUNT_ID_MIN..=ACCOUNT_ID_MAX).contains(&self.sender_account_id.len());
        if conversation && account && self.retention <= NOT_KEPT {
            Ok(())
        } else {
            Err(Error::Input)
        }
    }

    fn header<'a>(&'a self, nonce: &'a [u8; 12]) -> MessageHeader<'a> {
        MessageHeader {
            conversation_id: &self.conversation_id,
            message_id: &self.message_id,
            sender_account_id: &self.sender_account_id,
            sender_device_id: &self.sender_device_id,
            retention: self.retention,
            nonce,
        }
    }
}

pub struct Content {
    pub content_type: u16,
    pub sent_at: u64,
    pub body: Vec<u8>,
}

/// The stored object: header, commitment and ciphertext.
pub struct Object {
    pub bytes: Vec<u8>,
    pub content_hash: [u8; 64],
}

/// Encrypts the content once for all recipients.
pub fn seal(outline: &Outline, content: &Content, content_key: &[u8; 32], nonce: &[u8; 12]) -> Result<Object> {
    outline.check()?;
    if content.body.len() > BODY_MAX {
        return Err(Error::Input);
    }
    let header = outline.header(nonce);
    let plain = Zeroizing::new(content::encode_content(content.content_type, content.sent_at, &content.body));
    let (commitment, ciphertext) = content::encrypt(content_key, &header, &plain)?;
    let content_hash = content::content_hash(&header, &commitment, &ciphertext);
    let mut bytes = header.encode();
    bytes.extend_from_slice(&commitment);
    bytes.extend_from_slice(&ciphertext);
    Ok(Object { bytes, content_hash })
}

/// One recipient device and the session that leads to it.
pub struct Recipient<'a> {
    pub sender: &'a mut Sender,
    pub device_id: &'a [u8; DEVICE_ID],
    pub state: Option<&'a State>,
    pub nonce: [u8; 12],
}

/// Builds the packet that carries the content key to each recipient, in the order given.
/// Steps that are due are taken before this call. If it fails part of the way, the sessions
/// already used have moved forward, which the receivers tolerate.
pub fn packets(object: &Object, retention: u8, content_key: &[u8; 32], recipients: &mut [Recipient]) -> Result<Vec<Vec<u8>>> {
    if recipients.len() > RECIPIENTS_MAX || retention > NOT_KEPT {
        return Err(Error::Input);
    }
    let mut data = Zeroizing::new([0u8; 33]);
    data[0] = retention;
    data[1..].copy_from_slice(content_key);
    recipients
        .iter_mut()
        .map(|recipient| {
            recipient.sender.packet(&Outgoing {
                content_hash: Some(&object.content_hash),
                recipient_device_id: recipient.device_id,
                state: recipient.state,
                payload_type: PAYLOAD_CONTENT_KEY,
                data: &data[..],
                nonce: recipient.nonce,
            })
        })
        .collect()
}

/// What a recipient keeps from a packet until it fetches the object.
pub struct ContentKey {
    pub retention: u8,
    pub key: Zeroizing<[u8; 32]>,
    pub content_hash: [u8; 64],
    pub state: Option<State>,
}

/// Opens the packet of a message with the content hash the service gave for it
/// (section 8.3, step 2).
pub fn receive_key(receiver: &mut Receiver, packet: &Packet, content_hash: &[u8; 64], own_device_id: &[u8; DEVICE_ID], keys: &dyn PrivateKeys, now: u64) -> Result<ContentKey> {
    let received = receiver.receive(packet, Some(content_hash), own_device_id, keys, now)?;
    if received.payload_type != PAYLOAD_CONTENT_KEY || received.data.len() != 33 || received.data[0] > NOT_KEPT {
        return Err(Error::Rejected);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&received.data[1..]);
    Ok(ContentKey { retention: received.data[0], key, content_hash: *content_hash, state: received.state })
}

/// Opens the object of a message (section 8.3, steps 5 to 7). `expected` is the conversation
/// and message the packet was delivered for, the sender bound to the session it came on, and
/// the retention the packet stated.
pub fn open(object: &[u8], expected: &Outline, content_key: &ContentKey) -> Result<Content> {
    let mut reader = Reader::new(object);
    if reader.u8()? != 1 || reader.u16()? != SUITE {
        return Err(Error::Input);
    }
    let outline = Outline {
        conversation_id: reader.vec(CONVERSATION_ID_MIN, CONVERSATION_ID_MAX)?.to_vec(),
        message_id: reader.array()?,
        sender_account_id: reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec(),
        sender_device_id: reader.array()?,
        retention: reader.u8()?,
    };
    let nonce: [u8; 12] = reader.array()?;
    let commitment = reader.bytes(COMMITMENT)?;
    let ciphertext = reader.bytes(reader.remaining())?;
    let header = outline.header(&nonce);
    if &outline != expected || outline.retention != content_key.retention || !equal(&content::content_hash(&header, commitment, ciphertext), &content_key.content_hash) {
        return Err(Error::Rejected);
    }
    let plain = Zeroizing::new(content::decrypt(&content_key.key[..], &header, commitment, ciphertext)?);
    let mut reader = Reader::new(&plain);
    let content = Content { content_type: reader.u16()?, sent_at: reader.u64()?, body: reader.vec(0, BODY_MAX)?.to_vec() };
    reader.finish()?;
    Ok(content)
}

/// The content hash of a stored object, for reading history.
pub fn content_hash_of(object: &[u8]) -> Result<[u8; 64]> {
    let mut reader = Reader::new(object);
    if reader.u8()? != 1 || reader.u16()? != SUITE {
        return Err(Error::Input);
    }
    reader.vec(CONVERSATION_ID_MIN, CONVERSATION_ID_MAX)?;
    reader.bytes(16)?;
    reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?;
    reader.bytes(DEVICE_ID + 1 + 12)?;
    let header = &object[..object.len() - reader.remaining()];
    let commitment = reader.bytes(COMMITMENT)?;
    let ciphertext = reader.bytes(reader.remaining())?;
    Ok(crate::encoding::hash(&crate::encoding::frame(&[&crate::encoding::label("content hash"), header, commitment, ciphertext])))
}

/// What a service reads from an object before it stores it. Nothing here is secret: the
/// header is in clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    pub conversation_id: Vec<u8>,
    pub message_id: [u8; 16],
    pub account_id: Vec<u8>,
    pub device_id: [u8; DEVICE_ID],
    pub retention: u8,
    pub content_hash: [u8; 64],
}

pub fn inspect(object: &[u8]) -> Result<Inspected> {
    let mut reader = Reader::new(object);
    if reader.u8()? != 1 || reader.u16()? != SUITE {
        return Err(Error::Input);
    }
    let conversation_id = reader.vec(CONVERSATION_ID_MIN, CONVERSATION_ID_MAX)?.to_vec();
    let message_id = reader.array()?;
    let account_id = reader.vec(ACCOUNT_ID_MIN, ACCOUNT_ID_MAX)?.to_vec();
    let device_id = reader.array()?;
    let retention = reader.u8()?;
    Ok(Inspected { conversation_id, message_id, account_id, device_id, retention, content_hash: content_hash_of(object)? })
}

/// The message identifier in the header of a stored object.
pub fn message_id_of(object: &[u8]) -> Result<[u8; 16]> {
    let mut reader = Reader::new(object);
    if reader.u8()? != 1 || reader.u16()? != SUITE {
        return Err(Error::Input);
    }
    reader.vec(CONVERSATION_ID_MIN, CONVERSATION_ID_MAX)?;
    reader.array()
}
