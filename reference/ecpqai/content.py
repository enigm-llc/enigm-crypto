"""Message objects of section 8.2."""

from dataclasses import dataclass

from . import SUITE
from .encoding import H, frame, label, u8, u16, vec
from .padding import pad, unpad
from .primitives import hkdf_expand, hkdf_extract, open_, seal


@dataclass(frozen=True)
class MessageHeader:
    conversation_id: bytes
    message_id: bytes
    sender_account_id: bytes
    sender_device_id: bytes
    retention: int
    nonce: bytes
    version: int = 1
    suite: int = SUITE

    def encode(self) -> bytes:
        if len(self.message_id) != 16 or len(self.sender_device_id) != 16 or len(self.nonce) != 12:
            raise ValueError("invalid header field length")
        return (
            u8(self.version) + u16(self.suite)
            + vec(self.conversation_id) + self.message_id
            + vec(self.sender_account_id) + self.sender_device_id
            + u8(self.retention) + self.nonce
        )


def _keys(content_key: bytes, header: MessageHeader) -> tuple[bytes, bytes, bytes]:
    if len(content_key) != 32:
        raise ValueError("content key must be 32 bytes")
    hh = H(frame(label("content header"), header.encode()))
    prk = hkdf_extract(label("content key"), content_key)
    return hh, hkdf_expand(prk, frame(b"enc", hh), 32), hkdf_expand(prk, frame(b"commit", hh), 32)


def encode_content(content_type: int, sent_at: int, body: bytes) -> bytes:
    return u16(content_type) + sent_at.to_bytes(8, "big") + vec(body)


def encrypt(content_key: bytes, header: MessageHeader, content: bytes) -> tuple[bytes, bytes]:
    """Returns the commitment and the ciphertext."""
    hh, k_enc, com = _keys(content_key, header)
    return com, seal(k_enc, header.nonce, frame(label("content"), hh, com), pad(content))


def content_hash(header: MessageHeader, com: bytes, ciphertext: bytes) -> bytes:
    return H(frame(label("content hash"), header.encode(), com, ciphertext))


def decrypt(content_key: bytes, header: MessageHeader, com: bytes, ciphertext: bytes) -> bytes:
    hh, k_enc, expected = _keys(content_key, header)
    if expected != com:
        raise ValueError("key commitment mismatch")
    return unpad(open_(k_enc, header.nonce, frame(label("content"), hh, com), ciphertext))
