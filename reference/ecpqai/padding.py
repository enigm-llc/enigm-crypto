"""Length padding of section 3.4."""

from .encoding import u32


def padme(n: int) -> int:
    if n < 64:
        raise ValueError("Padme is defined from 64 bytes")
    e = n.bit_length() - 1
    s = e.bit_length()
    mask = (1 << (e - s)) - 1
    return (n + mask) & ~mask


def padded_length(n: int) -> int:
    return 64 if n < 64 else padme(n)


def pad(data: bytes) -> bytes:
    body = u32(len(data)) + data
    return body.ljust(padded_length(len(body)), b"\x00")


def unpad(padded: bytes) -> bytes:
    if len(padded) < 64:
        raise ValueError("not a padded length")
    length = int.from_bytes(padded[:4], "big")
    if 4 + length > len(padded) or any(padded[4 + length:]):
        raise ValueError("invalid padding")
    if padded_length(4 + length) != len(padded):
        raise ValueError("padding does not match the length")
    return padded[4:4 + length]
