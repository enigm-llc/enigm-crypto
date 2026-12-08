"""History keys and capsules of section 10."""

from .encoding import H32, frame, label, u8, u32
from .primitives import kdf, open_, seal


def _capsule_context(account_id: bytes, epoch: int, conversation_id: bytes, message_id: bytes,
                     sender_account_id: bytes, sender_device_id: bytes, content_hash: bytes) -> bytes:
    return frame(label("capsule"), account_id, u32(epoch), conversation_id, message_id,
                 sender_account_id, sender_device_id, content_hash)


def wrap(history_key: bytes, epoch: int, nonce: bytes, content_key: bytes, **binding: bytes) -> bytes:
    """A 64-byte capsule."""
    ctx = _capsule_context(epoch=epoch, **binding)
    key = kdf(ctx, history_key, b"wrap", 32)
    return u32(epoch) + nonce + seal(key, nonce, ctx, content_key)


def unwrap(history_key: bytes, capsule: bytes, **binding: bytes) -> bytes:
    if len(capsule) != 64:
        raise ValueError("a capsule is 64 bytes")
    epoch, nonce = int.from_bytes(capsule[:4], "big"), capsule[4:16]
    ctx = _capsule_context(epoch=epoch, **binding)
    return open_(kdf(ctx, history_key, b"wrap", 32), nonce, ctx, capsule[16:])


def check(account_id: bytes, history_key: bytes) -> bytes:
    return H32(frame(label("history check"), account_id, history_key))


def link(account_id: bytes, epoch: int, newer_key: bytes, older_key: bytes, nonce: bytes) -> bytes:
    """Lets the holder of the key of `epoch + 1` open the key of `epoch`."""
    ctx = frame(label("history link"), account_id, u32(epoch))
    return nonce + seal(kdf(ctx, newer_key, b"link", 32), nonce, ctx, older_key)


def open_link(account_id: bytes, epoch: int, newer_key: bytes, record: bytes) -> bytes:
    ctx = frame(label("history link"), account_id, u32(epoch))
    return open_(kdf(ctx, newer_key, b"link", 32), record[:12], ctx, record[12:])


def rotation_transfer(account_id: bytes, new_epoch: int, current_key: bytes, new_key: bytes, nonce: bytes) -> bytes:
    ctx = frame(label("history next"), account_id, u32(new_epoch))
    return u8(1) + u32(new_epoch) + nonce + seal(kdf(ctx, current_key, b"next", 32), nonce, ctx, new_key)


def open_rotation_transfer(account_id: bytes, current_key: bytes, transfer: bytes) -> tuple[int, bytes]:
    if transfer[:1] != u8(1):
        raise ValueError("not a rotation transfer")
    new_epoch = int.from_bytes(transfer[1:5], "big")
    ctx = frame(label("history next"), account_id, u32(new_epoch))
    return new_epoch, open_(kdf(ctx, current_key, b"next", 32), transfer[5:17], ctx, transfer[17:])
