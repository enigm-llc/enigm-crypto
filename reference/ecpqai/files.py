"""Attachment streams of section 9."""

from . import SUITE
from .encoding import H, H32, frame, label, u8, u16, u32, u64
from .padding import padded_length
from .primitives import hkdf_expand, hkdf_extract, open_, seal

CHUNK = 65536
TAG = 16


def header(file_id: bytes, salt: bytes) -> bytes:
    if len(file_id) != 16 or len(salt) != 32:
        raise ValueError("invalid header field length")
    return u8(1) + u16(SUITE) + file_id + salt + u32(CHUNK)


def _keys(file_key: bytes, encoded_header: bytes) -> tuple[bytes, bytes, bytes]:
    fh = H(frame(label("file header"), encoded_header))
    prk = hkdf_extract(encoded_header[19:51], file_key)
    return (fh, hkdf_expand(prk, frame(label("file stream"), fh), 32),
            hkdf_expand(prk, frame(label("file commit"), fh), 32))


def _nonce(index: int, last: bool) -> bytes:
    return u8(1 if last else 0) + bytes(3) + u64(index)


def encrypt(file_key: bytes, encoded_header: bytes, data: bytes) -> tuple[bytes, list[bytes], bytes, bytes]:
    """Returns the commitment, the chunks, the chunk list and the file hash."""
    fh, key, com = _keys(file_key, encoded_header)
    stream = u64(len(data)) + data
    stream = stream.ljust(padded_length(len(stream)), b"\x00")
    pieces = [stream[i:i + CHUNK] for i in range(0, len(stream), CHUNK)]
    aad = frame(label("file chunk"), fh, com)
    chunks = [seal(key, _nonce(i, i == len(pieces) - 1), aad, piece) for i, piece in enumerate(pieces)]
    chunk_list = b"".join(H32(chunk) for chunk in chunks)
    return com, chunks, chunk_list, H(frame(label("file"), encoded_header, com, chunk_list))


def decrypt(file_key: bytes, encoded_header: bytes, com: bytes, chunks: list[bytes],
            chunk_list: bytes, file_hash: bytes) -> bytes:
    fh, key, expected = _keys(file_key, encoded_header)
    if expected != com:
        raise ValueError("key commitment mismatch")
    if H(frame(label("file"), encoded_header, com, chunk_list)) != file_hash:
        raise ValueError("file hash mismatch")
    if len(chunk_list) != 32 * len(chunks) or not chunks:
        raise ValueError("chunk list does not match the chunks")
    aad = frame(label("file chunk"), fh, com)
    stream = b""
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        if H32(chunk) != chunk_list[32 * i:32 * i + 32]:
            raise ValueError("chunk does not match the list")
        if not last and len(chunk) != CHUNK + TAG:
            raise ValueError("short chunk before the last")
        stream += open_(key, _nonce(i, last), aad, chunk)
    length = int.from_bytes(stream[:8], "big")
    if 8 + length > len(stream) or any(stream[8 + length:]) or padded_length(8 + length) != len(stream):
        raise ValueError("invalid stream padding")
    return stream[8:8 + length]
