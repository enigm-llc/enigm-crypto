"""Encodings of published keys and of the setup: sections 3.1, 5 and 7.2.

Only the bytes and the identifiers. Public keys, ciphertexts and signatures
are inputs.
"""

from dataclasses import dataclass

from .encoding import H, H32, frame, label, u8, u16, u32, u64, vec

SUITE = 0x0001
DAY = 24 * 60 * 60 * 1000


def signature_transcript(purpose: bytes, message: bytes) -> bytes:
    """What Ed25519 and ML-DSA-87 both sign."""
    return frame(label("signature"), u16(SUITE), purpose, H(message))


def identity_key_id(ed25519: bytes, mldsa: bytes) -> bytes:
    _lengths((ed25519, 32), (mldsa, 2592))
    return H32(frame(label("identity"), u16(SUITE), ed25519, mldsa))


@dataclass(frozen=True)
class Owner:
    account_id: bytes
    device_id: bytes
    serial: int
    not_before: int
    not_after: int

    def encode(self, lifetime: int) -> bytes:
        _lengths((self.device_id, 16))
        if not 16 <= len(self.account_id) <= 64:
            raise ValueError("account identifier out of bounds")
        if not 0 < self.not_after - self.not_before <= lifetime:
            raise ValueError("validity out of bounds")
        return (u16(SUITE) + vec(self.account_id) + self.device_id + u32(self.serial)
                + u64(self.not_before) + u64(self.not_after))


def receive_key(owner: Owner, x25519: bytes, mlkem: bytes) -> bytes:
    _lengths((x25519, 32), (mlkem, 1568))
    return owner.encode(14 * DAY) + x25519 + mlkem


def receive_key_id(encoded: bytes) -> bytes:
    return H32(frame(label("receive key"), encoded))


def setup_key(owner: Owner, x25519: bytes, mlkem: bytes, frodo: bytes) -> bytes:
    _lengths((x25519, 32), (mlkem, 1568), (frodo, 21520))
    return owner.encode(90 * DAY) + x25519 + mlkem + frodo


def setup_key_id(encoded: bytes) -> bytes:
    return H32(frame(label("setup key"), encoded))


def setup_header(setup_key_id_: bytes, receive_key_id_: bytes, ephemeral: bytes, mlkem_ct: bytes,
                 frodo_ct: bytes, created: int, flags: int, nonce: bytes) -> bytes:
    _lengths((setup_key_id_, 32), (receive_key_id_, 32), (ephemeral, 32),
             (mlkem_ct, 1568), (frodo_ct, 21696), (nonce, 12))
    if flags not in (0, 1):
        raise ValueError("unknown flags")
    return (u8(1) + u16(SUITE) + setup_key_id_ + receive_key_id_ + ephemeral + mlkem_ct
            + frodo_ct + u64(created) + u8(flags) + nonce)


def setup_claims(sender_account_id: bytes, sender_device_id: bytes, sender_era: int, sender_seq: int,
                 sender_head: bytes, recipient_era: int, recipient_seq: int, recipient_head: bytes) -> bytes:
    _lengths((sender_device_id, 16), (sender_head, 32), (recipient_head, 32))
    if not 16 <= len(sender_account_id) <= 64:
        raise ValueError("account identifier out of bounds")
    return (vec(sender_account_id) + sender_device_id + u32(sender_era) + u32(sender_seq) + sender_head
            + u32(recipient_era) + u32(recipient_seq) + recipient_head)


def setup_signed_message(th: bytes, claims: bytes) -> bytes:
    return frame(th, claims)


def _lengths(*pairs: tuple[bytes, int]) -> None:
    for value, length in pairs:
        if len(value) != length:
            raise ValueError(f"expected {length} bytes, got {len(value)}")


def suites(values: list[int]) -> bytes:
    """A count followed by the suites, in strictly increasing order."""
    if not 1 <= len(values) <= 8 or any(a >= b for a, b in zip(values, values[1:])):
        raise ValueError("suites must be one to eight, strictly increasing")
    return u8(len(values)) + b"".join(u16(value) for value in values)


def device_list_entry(account_id: bytes, era: int, seq: int, previous: bytes, previous_era_head: bytes,
                      action: int, device_id: bytes, signer: bytes, time: int, body: bytes) -> bytes:
    """`body` is what follows the common fields: identity and suites for an
    add (1), nothing for a remove (2), suites for an update (3)."""
    _lengths((previous, 64), (previous_era_head, 64), (device_id, 16), (signer, 16))
    if not 16 <= len(account_id) <= 64 or action not in (1, 2, 3):
        raise ValueError("bad entry")
    return (u8(1) + vec(account_id) + u32(era) + u32(seq) + previous + previous_era_head
            + u8(action) + device_id + signer + u64(time) + body)


def entry_hash(encoded: bytes, signature: bytes) -> bytes:
    return H(frame(label("device list entry"), encoded, signature))


def membership_change(action: int, account_id: bytes, role: int) -> bytes:
    """Section 8.7: 1 add, 2 remove (role 0), 3 role; role 0 member, 1 administrator."""
    if action not in (1, 2, 3) or role not in (0, 1) or (action == 2 and role != 0) \
            or not 16 <= len(account_id) <= 64:
        raise ValueError("bad change")
    return u8(action) + vec(account_id) + u8(role)


def membership_entry(conversation_id: bytes, seq: int, previous: bytes, signer_account_id: bytes,
                     signer_device_id: bytes, signer_era: int, signer_seq: int, signer_head: bytes,
                     time: int, changes: list[bytes]) -> bytes:
    _lengths((previous, 64), (signer_device_id, 16), (signer_head, 16))
    if not 16 <= len(conversation_id) <= 64 or not 16 <= len(signer_account_id) <= 64 \
            or not 1 <= len(changes) <= 100:
        raise ValueError("bad membership entry")
    return (u8(1) + u16(SUITE) + vec(conversation_id) + u32(seq) + previous + vec(signer_account_id)
            + signer_device_id + u32(signer_era) + u32(signer_seq) + signer_head + u64(time)
            + u8(len(changes)) + b"".join(changes))


def membership_entry_hash(encoded: bytes, signature: bytes) -> bytes:
    return H(frame(label("membership entry"), encoded, signature))


def verification_code(first: bytes, second: bytes) -> str:
    low, high = sorted((first, second))
    digest = H(frame(label("verification code"), low, high))
    return "".join(f"{int.from_bytes(digest[i:i + 5], 'big') % 100000:05d}" for i in range(0, 60, 5))
