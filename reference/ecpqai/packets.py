"""Packets: section 7.6."""

from . import session
from .encoding import u8, u32, vec
from .primitives import open_, seal

SETUP, STEP, STATE, DETACHED = 1, 2, 4, 8


def step(receive_key_id: bytes, ephemeral: bytes, mlkem_ct: bytes,
         setup_key_id: bytes | None = None, frodo_ct: bytes | None = None) -> bytes:
    if (len(receive_key_id), len(ephemeral), len(mlkem_ct)) != (32, 32, 1568):
        raise ValueError("wrong length in a step")
    if setup_key_id is None:
        return u8(1) + receive_key_id + ephemeral + mlkem_ct
    if (len(setup_key_id), len(frodo_ct)) != (32, 21696):
        raise ValueError("wrong length in a deep step")
    return u8(2) + receive_key_id + ephemeral + mlkem_ct + setup_key_id + frodo_ct


def state(sender_era: int, sender_seq: int, sender_head: bytes, recipient_era: int,
          recipient_seq: int, recipient_head: bytes, sender_receive_key: bytes) -> bytes:
    if (len(sender_head), len(recipient_head), len(sender_receive_key)) != (16, 16, 8):
        raise ValueError("wrong length in a state section")
    return (u32(sender_era) + u32(sender_seq) + sender_head + u32(recipient_era)
            + u32(recipient_seq) + recipient_head + sender_receive_key)


def header(sid: bytes, epoch: int, n: int, *, setup: tuple[bytes, bytes] | None = None,
           step_: tuple[int, bytes] | None = None, state_: bytes | None = None,
           detached: bool = False) -> bytes:
    """Every byte of a packet before the nonce."""
    flags = 1 << 4
    flags |= SETUP if setup else 0
    flags |= STEP if step_ else 0
    flags |= STATE if state_ else 0
    flags |= DETACHED if detached else 0
    out = u8(flags) + sid[:8] + u32(epoch) + u32(n)
    if setup:
        out += setup[0] + vec(setup[1])
    if step_:
        out += u32(step_[0]) + step_[1]
    if state_:
        out += state_
    return out


def build(message_key: bytes, header_: bytes, binding: bytes, nonce: bytes,
          payload_type: int, data: bytes) -> bytes:
    body = seal(message_key, nonce, session.packet_aad(header_, binding), u8(payload_type) + data)
    return header_ + nonce + body


def read(message_key: bytes, packet: bytes, header_length: int, binding: bytes) -> tuple[int, bytes]:
    header_, nonce, body = packet[:header_length], packet[header_length:header_length + 12], packet[header_length + 12:]
    payload = open_(message_key, nonce, session.packet_aad(header_, binding), body)
    return payload[0], payload[1:]
