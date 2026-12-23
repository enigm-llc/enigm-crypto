//! A message from one device to several: one object, one packet each.

use ecpqai_core::keys::{Owner, ReceiveKey, ReceivePrivateKey, SetupKey, SetupPrivateKey};
use ecpqai_core::message::{self, Content, Outline, Recipient};
use ecpqai_core::packet::{Packet, PAYLOAD_CONTENT_KEY, PAYLOAD_CONTROL, PAYLOAD_HISTORY_KEY, PAYLOAD_NONE};
use ecpqai_core::receiving::{PrivateKeys, Receiver};
use ecpqai_core::sending::{Outgoing, Sender};
use ecpqai_core::setup::{self, Claims, Device, Own, Randomness};
use ecpqai_core::{signature, Error};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;

struct Keys {
    setup_key: SetupKey,
    setup_private_key: SetupPrivateKey,
}

impl PrivateKeys for Keys {
    fn receive_key(&self, _: &[u8; 32]) -> Option<(&ReceiveKey, &ReceivePrivateKey)> {
        None
    }

    fn setup_key(&self, _: &[u8; 32]) -> Option<(&SetupKey, &SetupPrivateKey)> {
        Some((&self.setup_key, &self.setup_private_key))
    }
}

struct Peer {
    device_id: [u8; 16],
    sender: Sender,
    receiver: Receiver,
    keys: Keys,
}

/// A session from the sending device to the device `tag`.
fn peer(tag: u8) -> Peer {
    let identity = signature::PrivateKey { ed25519: Zeroizing::new([1; 32]), ml_dsa: Zeroizing::new([2; 32]) };
    let identity_public_key = signature::public_key(&identity).unwrap();
    let device_id = [tag; 16];
    let account_id = vec![tag; 16];
    let setup_private_key = SetupPrivateKey { x25519: Zeroizing::new([tag; 32]), ml_kem: Zeroizing::new([tag; 64]), frodo: Zeroizing::new([tag; 112]) };
    let owner = Owner { account_id: account_id.clone(), device_id, serial: 1, not_before: NOW - DAY, not_after: NOW + DAY };
    let keys = Keys { setup_key: setup_private_key.public(owner).unwrap(), setup_private_key };
    let claims = Claims { sender_account_id: vec![0xaa; 16], sender_device_id: [0xa1; 16], sender_era: 1, sender_seq: 1, sender_head: [3; 32], recipient_era: 1, recipient_seq: 1, recipient_head: [4; 32] };
    let identity_key_id = [9; 32];
    let device = Device { account_id: &account_id, device_id: &device_id, identity_key_id: &identity_key_id };
    let randomness = Randomness { ephemeral: Zeroizing::new([tag ^ 0x40; 32]), ml_kem: Zeroizing::new([42; 32]), frodo: Zeroizing::new([43; 96]), nonce: [44; 12], signature: Zeroizing::new([45; 32]) };
    let sent = setup::send(&identity, &identity_public_key, &claims, &device, &keys.setup_key, None, NOW, b"", &randomness).unwrap();
    let own = Own { device, setup_key: &keys.setup_key, setup_private_key: &keys.setup_private_key, receive_key: None };
    let accepted = setup::receive(&sent.header, &sent.sealed, &own, NOW, b"").unwrap().verify(&identity_public_key).unwrap();
    let receiver = Receiver::new(&accepted);
    let mut sender = Sender::new(sent, [0; 32], NOW, 50).unwrap();
    sender.accepted(0);
    Peer { device_id, sender, receiver, keys }
}

fn outline(retention: u8) -> Outline {
    Outline { conversation_id: vec![0xc0; 16], message_id: [0x11; 16], sender_account_id: vec![0xaa; 16], sender_device_id: [0xa1; 16], retention }
}

fn content(body: &[u8]) -> Content {
    Content { content_type: 1, sent_at: NOW, body: body.to_vec() }
}

fn send(peers: &mut [Peer], outline: &Outline, body: &[u8], key: &[u8; 32]) -> (message::Object, Vec<Vec<u8>>) {
    let object = message::seal(outline, &content(body), key, &[0x55; 12]).unwrap();
    let mut recipients: Vec<_> = peers.iter_mut().enumerate().map(|(i, peer)| Recipient { sender: &mut peer.sender, device_id: &peer.device_id, state: None, nonce: [i as u8; 12] }).collect();
    let packets = message::packets(&object, outline.retention, key, &mut recipients).unwrap();
    (object, packets)
}

fn receive(peer: &mut Peer, packet: &[u8], content_hash: &[u8; 64]) -> Result<message::ContentKey, Error> {
    let parsed = Packet::decode(packet)?;
    message::receive_key(&mut peer.receiver, &parsed, content_hash, &peer.device_id, &peer.keys, NOW)
}

#[test]
fn every_recipient_opens_the_same_object() {
    let mut peers = vec![peer(1), peer(2), peer(3)];
    let expected = outline(message::KEPT);
    let (object, packets) = send(&mut peers, &expected, b"hello, all", &[7; 32]);
    assert_eq!(packets.len(), 3);
    assert!(packets.iter().all(|packet| packet.len() == 79));
    // Header, commitment, padded content and tag: nothing per recipient.
    assert_eq!(object.bytes.len(), (1 + 2 + 20 + 16 + 20 + 16 + 1 + 12) + 32 + 64 + 16);

    for (peer, packet) in peers.iter_mut().zip(&packets) {
        let key = receive(peer, packet, &object.content_hash).unwrap();
        assert_eq!((key.retention, key.key.to_vec()), (message::KEPT, vec![7; 32]));
        let opened = message::open(&object.bytes, &expected, &key).unwrap();
        assert_eq!((opened.content_type, opened.sent_at, &opened.body[..]), (1, NOW, &b"hello, all"[..]));
    }
    // A packet opens only on the session it was made for.
    let (object, packets) = send(&mut peers, &expected, b"again", &[8; 32]);
    assert_eq!(receive(&mut peers[0], &packets[1], &object.content_hash).err(), Some(Error::Rejected));
    assert!(receive(&mut peers[0], &packets[0], &object.content_hash).is_ok());
}

#[test]
fn the_packet_of_a_message_carries_a_content_key_and_nothing_else() {
    let mut peers = vec![peer(1)];
    let (object, _) = send(&mut peers, &outline(message::KEPT), b"hello", &[7; 32]);
    let mut key = vec![message::KEPT];
    key.extend([7; 32]);
    let mut received = |payload_type: u8, data: &[u8]| {
        let peer = &mut peers[0];
        let packet = peer.sender.packet(&Outgoing { content_hash: Some(&object.content_hash), recipient_device_id: &peer.device_id, state: None, payload_type, data, nonce: [9; 12] }).unwrap();
        receive(peer, &packet, &object.content_hash).map(|key| key.retention)
    };
    assert_eq!(received(PAYLOAD_CONTENT_KEY, &key), Ok(message::KEPT));
    for other in [PAYLOAD_NONE, PAYLOAD_HISTORY_KEY, PAYLOAD_CONTROL, 4] {
        assert_eq!(received(other, &key), Err(Error::Rejected), "payload type {other}");
    }
    assert_eq!(received(PAYLOAD_CONTENT_KEY, &key[..32]), Err(Error::Rejected));
}

#[test]
fn a_member_cannot_pass_other_content_as_the_senders() {
    let mut peers = vec![peer(1), peer(2)];
    let expected = outline(message::KEPT);
    let (object, packets) = send(&mut peers, &expected, b"what the sender wrote", &[7; 32]);
    let key = receive(&mut peers[0], &packets[0], &object.content_hash).unwrap();

    // The other member knows the content key and builds another object under the same header.
    let forged = message::seal(&expected, &content(b"what a member wrote"), &[7; 32], &[0x55; 12]).unwrap();
    assert_ne!(forged.content_hash, object.content_hash);
    assert_eq!(message::open(&forged.bytes, &expected, &key).err(), Some(Error::Rejected));
    // Nor does the packet open if the service presents the forged hash with it.
    assert_eq!(receive(&mut peers[1], &packets[1], &forged.content_hash).err(), Some(Error::Rejected));
    assert!(receive(&mut peers[1], &packets[1], &object.content_hash).is_ok());
}

#[test]
fn the_object_must_be_the_one_the_packet_named() {
    let mut peers = vec![peer(1)];
    let expected = outline(message::KEPT);
    let (object, packets) = send(&mut peers, &expected, b"body", &[7; 32]);
    let key = receive(&mut peers[0], &packets[0], &object.content_hash).unwrap();

    let mut other_conversation = expected.clone();
    other_conversation.conversation_id = vec![0xc1; 16];
    assert_eq!(message::open(&object.bytes, &other_conversation, &key).err(), Some(Error::Rejected));
    let mut other_sender = expected.clone();
    other_sender.sender_device_id = [0xa2; 16];
    assert_eq!(message::open(&object.bytes, &other_sender, &key).err(), Some(Error::Rejected));

    for offset in [0usize, 3, 30, 80, object.bytes.len() - 40, object.bytes.len() - 1] {
        let mut altered = object.bytes.clone();
        altered[offset] ^= 1;
        assert!(message::open(&altered, &expected, &key).is_err(), "offset {offset}");
    }
    let mut longer = object.bytes.clone();
    longer.push(0);
    assert_eq!(message::open(&longer, &expected, &key).err(), Some(Error::Rejected));
    assert!(message::open(&object.bytes, &expected, &key).is_ok());
}

#[test]
fn retention_is_stated_by_the_packet_and_the_object() {
    let mut peers = vec![peer(1)];
    let expected = outline(message::NOT_KEPT);
    let (object, packets) = send(&mut peers, &expected, b"once", &[7; 32]);
    let key = receive(&mut peers[0], &packets[0], &object.content_hash).unwrap();
    assert_eq!(key.retention, message::NOT_KEPT);
    assert!(message::open(&object.bytes, &expected, &key).is_ok());

    // An object that says it is kept, with a packet that says it is not.
    let kept = outline(message::KEPT);
    let object = message::seal(&kept, &content(b"once"), &[7; 32], &[0x55; 12]).unwrap();
    let mut recipients = vec![Recipient { sender: &mut peers[0].sender, device_id: &[1; 16], state: None, nonce: [9; 12] }];
    let packets = message::packets(&object, message::NOT_KEPT, &[7; 32], &mut recipients).unwrap();
    let key = receive(&mut peers[0], &packets[0], &object.content_hash).unwrap();
    assert_eq!(message::open(&object.bytes, &kept, &key).err(), Some(Error::Rejected));
}

#[test]
fn limits_are_enforced() {
    let too_long = Content { content_type: 1, sent_at: NOW, body: vec![0; message::BODY_MAX + 1] };
    assert_eq!(message::seal(&outline(0), &too_long, &[7; 32], &[0; 12]).err(), Some(Error::Input));
    let largest = Content { content_type: 1, sent_at: NOW, body: vec![0; message::BODY_MAX] };
    assert!(message::seal(&outline(0), &largest, &[7; 32], &[0; 12]).is_ok());
    assert_eq!(message::seal(&outline(2), &content(b""), &[7; 32], &[0; 12]).err(), Some(Error::Input));
    let mut short_conversation = outline(0);
    short_conversation.conversation_id = vec![1; 15];
    assert_eq!(message::seal(&short_conversation, &content(b""), &[7; 32], &[0; 12]).err(), Some(Error::Input));
}
