"""HMAC, HKDF and AES-256-GCM over SHA-512."""

import hashlib
import hmac as _hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HASH_LEN = 64


def hmac(key: bytes, message: bytes) -> bytes:
    return _hmac.new(key, message, hashlib.sha512).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac(salt if salt else bytes(HASH_LEN), ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * HASH_LEN:
        raise ValueError("output too long")
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac(prk, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


def kdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    _check(key, nonce)
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def open_(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    _check(key, nonce)
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def _check(key: bytes, nonce: bytes) -> None:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("AES-256-GCM needs a 32-byte key and a 12-byte nonce")
