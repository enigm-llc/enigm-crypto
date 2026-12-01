"""Integers, framing, labels and hashes as defined in section 2."""

import hashlib


def u8(value: int) -> bytes:
    return value.to_bytes(1, "big")


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def vec(data: bytes) -> bytes:
    """A u32 length followed by the bytes."""
    return u32(len(data)) + data


def frame(*parts: bytes) -> bytes:
    return b"".join(vec(part) for part in parts)


def label(purpose: str) -> bytes:
    return ("EC-PQAI v1 " + purpose).encode("ascii")


def H(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def H32(data: bytes) -> bytes:
    return H(data)[:32]


def H16(data: bytes) -> bytes:
    return H(data)[:16]
