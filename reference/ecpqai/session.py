"""Key schedule of a session: sections 7.2, 7.4 and 7.5.

Key encapsulation and signatures are outside this module. It takes the
shared secrets and the encoded structures as inputs.
"""

from .encoding import H, H16, frame, label, u32
from .primitives import hkdf_expand, hkdf_extract, hmac, kdf


def setup_transcript(header: bytes, recipient_account_id: bytes,
                     recipient_device_id: bytes, recipient_identity_key_id: bytes) -> bytes:
    return H(frame(label("setup"), header, recipient_account_id,
                   recipient_device_id, recipient_identity_key_id))


def setup_keys(th: bytes, ss_x: bytes, ss_m: bytes, ss_f: bytes,
               claims: bytes, psk: bytes = b"") -> dict[str, bytes]:
    """Seal key, session identifier and root derived from a setup."""
    prk = hkdf_extract(th, frame(ss_x, ss_m, ss_f, psk))
    return {
        "seal_key": hkdf_expand(prk, frame(label("setup seal")), 32),
        "sid": H16(frame(label("session"), th)),
        "root": hkdf_expand(prk, frame(label("session root"), H(claims)), 32),
    }


def epoch(root: bytes, secret: bytes, sid: bytes, number: int, transcript: bytes) -> tuple[bytes, bytes]:
    """Returns the root and the first chain key of an epoch."""
    out = kdf(root, secret, frame(label("epoch"), sid, u32(number), transcript), 64)
    return out[:32], out[32:]


def step_transcript(sid: bytes, number: int, step: bytes) -> bytes:
    return H(frame(label("step"), sid, u32(number), step))


def step_secret(ss_x: bytes, ss_m: bytes, ss_f: bytes | None = None) -> bytes:
    return frame(ss_x, ss_m) if ss_f is None else frame(ss_x, ss_m, ss_f)


def message_key(chain_key: bytes) -> bytes:
    return hmac(chain_key, b"\x01")[:32]


def next_chain_key(chain_key: bytes) -> bytes:
    return hmac(chain_key, b"\x02")[:32]


def packet_aad(header: bytes, binding: bytes) -> bytes:
    """`header` is every byte of the packet before the nonce."""
    return frame(label("packet"), H(header), binding)


def detached_binding(recipient_device_id: bytes) -> bytes:
    return frame(label("detached"), recipient_device_id)
