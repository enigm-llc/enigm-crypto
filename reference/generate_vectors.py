"""Writes the test vectors of the reference implementation.

Every input is fixed, so the output is the same on every run. Vectors cover
the parts of the protocol that do not involve key encapsulation or
signatures; those take their results as inputs here.
"""

import json
import sys
from pathlib import Path

from ecpqai import content, files, history, packets, session, structures
from ecpqai.encoding import H, u8
from ecpqai.padding import pad


def seq(start: int, length: int) -> bytes:
    return bytes((start + i) % 256 for i in range(length))


def hexed(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: hexed(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [hexed(item) for item in value]
    return value


def padding_vectors():
    return [{"data": seq(0, n), "padded": pad(seq(0, n))} for n in (0, 5, 60, 61, 300)]


def content_vector():
    header = content.MessageHeader(
        conversation_id=seq(0x10, 16), message_id=seq(0x20, 16),
        sender_account_id=seq(0x30, 16), sender_device_id=seq(0x40, 16),
        retention=0, nonce=seq(0x50, 12),
    )
    key = seq(0x60, 32)
    body = content.encode_content(1, 1_800_000_000_000, b"EC-PQAI")
    com, ciphertext = content.encrypt(key, header, body)
    return {
        "content_key": key, "header": header.encode(), "content": body,
        "commitment": com, "ciphertext": ciphertext,
        "content_hash": content.content_hash(header, com, ciphertext),
    }


def session_vector():
    header, claims = seq(0x01, 64), seq(0x02, 48)
    th = session.setup_transcript(header, seq(0x03, 16), seq(0x04, 16), seq(0x05, 32))
    ss = [seq(0x70, 32), seq(0x80, 32), seq(0x90, 32)]
    keys = session.setup_keys(th, *ss, claims)
    with_psk = session.setup_keys(th, *ss, claims, seq(0xA0, 32))
    r0, ck0 = session.epoch(keys["root"], b"", keys["sid"], 0, th)
    step = seq(0x06, 80)
    t1 = session.step_transcript(keys["sid"], 1, step)
    r1, ck1 = session.epoch(r0, session.step_secret(seq(0xB0, 32), seq(0xC0, 32)), keys["sid"], 1, t1)
    chain, message_keys = ck0, []
    for _ in range(3):
        message_keys.append(session.message_key(chain))
        chain = session.next_chain_key(chain)
    return {
        "setup_header": header, "recipient_account_id": seq(0x03, 16),
        "recipient_device_id": seq(0x04, 16), "recipient_identity_key_id": seq(0x05, 32),
        "claims": claims, "ss_x": ss[0], "ss_m": ss[1], "ss_f": ss[2],
        "th": th, "seal_key": keys["seal_key"], "sid": keys["sid"], "root": keys["root"],
        "psk": seq(0xA0, 32), "root_with_psk": with_psk["root"],
        "epoch0_root": r0, "epoch0_chain_key": ck0, "epoch0_message_keys": message_keys,
        "step": step, "step_ss_x": seq(0xB0, 32), "step_ss_m": seq(0xC0, 32),
        "step_transcript": t1, "epoch1_root": r1, "epoch1_chain_key": ck1,
        "packet_header": seq(0x07, 17),
        "packet_aad_detached": session.packet_aad(seq(0x07, 17), session.detached_binding(seq(0x04, 16))),
    }


def structures_vector():
    owner = dict(account_id=seq(0x30, 20), device_id=seq(0x40, 16), serial=7, not_before=1_800_000_000_000)
    receive_owner = structures.Owner(**owner, not_after=owner["not_before"] + 14 * structures.DAY)
    setup_owner = structures.Owner(**owner, not_after=owner["not_before"] + 90 * structures.DAY)
    x25519, mlkem, frodo = seq(0x01, 32), seq(0x02, 1568), seq(0x03, 21520)
    receive = structures.receive_key(receive_owner, x25519, mlkem)
    setup = structures.setup_key(setup_owner, x25519, mlkem, frodo)
    header = structures.setup_header(structures.setup_key_id(setup), structures.receive_key_id(receive),
                                     seq(0x04, 32), seq(0x05, 1568), seq(0x06, 21696),
                                     1_800_000_100_000, 1, seq(0x07, 12))
    claims = structures.setup_claims(seq(0x31, 24), seq(0x41, 16), 1, 4, seq(0x08, 32), 2, 9, seq(0x09, 32))
    ed25519, mldsa = seq(0x0A, 32), seq(0x0B, 2592)
    th = session.setup_transcript(header, owner["account_id"], owner["device_id"],
                                  structures.identity_key_id(ed25519, mldsa))
    return {
        "account_id": owner["account_id"], "device_id": owner["device_id"], "serial": owner["serial"],
        "not_before": owner["not_before"],
        "x25519": x25519, "mlkem_rule": "1568 bytes counting up from 02",
        "frodo_rule": "21520 bytes counting up from 03",
        "receive_key_hash": H(receive), "receive_key_id": structures.receive_key_id(receive),
        "setup_key_hash": H(setup), "setup_key_id": structures.setup_key_id(setup),
        "ephemeral": seq(0x04, 32), "mlkem_ct_rule": "1568 bytes counting up from 05",
        "frodo_ct_rule": "21696 bytes counting up from 06", "created": 1_800_000_100_000, "flags": 1,
        "nonce": seq(0x07, 12), "setup_header_hash": H(header),
        "sender_account_id": seq(0x31, 24), "sender_device_id": seq(0x41, 16),
        "sender_head": seq(0x08, 32), "recipient_head": seq(0x09, 32), "claims": claims,
        "identity_ed25519": ed25519, "identity_mldsa_rule": "2592 bytes counting up from 0b",
        "identity_key_id": structures.identity_key_id(ed25519, mldsa),
        "th": th,
        "signed_message": structures.signature_transcript(b"setup", structures.setup_signed_message(th, claims)),
    }


def packet_vector():
    sid, root, chain = seq(0x12, 16), seq(0x22, 32), seq(0x32, 32)
    content_hash, device = seq(0x42, 64), seq(0x52, 16)
    # A packet with a content key, the third of epoch 4.
    first = packets.build(session.message_key(chain), packets.header(sid, 4, 2), content_hash,
                          seq(0x62, 12), 1, u8(0) + seq(0x72, 32))
    # The next packet belongs to no message and carries a state section.
    chain_2 = session.next_chain_key(chain)
    state = packets.state(1, 4, seq(0x82, 16), 2, 9, seq(0x92, 16), seq(0xA2, 8))
    second = packets.build(session.message_key(chain_2), packets.header(sid, 4, 3, state_=state, detached=True),
                           session.detached_binding(device), seq(0x63, 12), 0, b"")
    # A step to epoch 5 and its first packet.
    step = packets.step(seq(0xB2, 32), seq(0xC2, 32), seq(0xD2, 1568))
    t = session.step_transcript(sid, 5, step)
    ss_x, ss_m = seq(0xE2, 32), seq(0xF2, 32)
    root_5, chain_5 = session.epoch(root, session.step_secret(ss_x, ss_m), sid, 5, t)
    third = packets.build(session.message_key(chain_5), packets.header(sid, 5, 0, step_=(4, step)),
                          content_hash, seq(0x64, 12), 3, b"step")
    return {
        "sid": sid, "root": root, "chain_key": chain, "content_hash": content_hash,
        "recipient_device_id": device, "content_key_packet": first,
        "state": state, "detached_packet": second,
        "step_hash": H(step), "step_rule": "kind 1, then bytes counting up from b2, c2 and d2",
        "step_ss_x": ss_x, "step_ss_m": ss_m,
        "root_5": root_5, "chain_key_5": chain_5, "step_packet_hash": H(third),
        "step_packet_length": len(third),
    }


def device_list_vector():
    account, first, second = seq(0x30, 20), seq(0x40, 16), seq(0x50, 16)
    identity = seq(0x0A, 32) + seq(0x0B, 2592)
    add = structures.device_list_entry(account, 0, 0, bytes(64), bytes(64), 1, first, first, 1_800_000_000_000,
                                       identity + structures.suites([1]))
    signature = seq(0x0C, 4691)
    head = structures.entry_hash(add, signature)
    update = structures.device_list_entry(account, 0, 1, head, bytes(64), 3, first, first, 1_800_000_000_001,
                                          structures.suites([1, 2]))
    remove = structures.device_list_entry(account, 0, 2, seq(0x0D, 64), bytes(64), 2, second, first,
                                          1_800_000_000_002, b"")
    return {
        "account_id": account, "first_device": first, "second_device": second,
        "identity_rule": "32 bytes counting up from 0a, then 2592 from 0b",
        "signature_rule": "4691 bytes counting up from 0c",
        "add_hash": H(add), "add_entry_hash": head, "update": update, "remove": remove,
        "verification_code": structures.verification_code(head, seq(0x10, 64)),
        "verification_other": seq(0x10, 64),
    }


def membership_vector():
    conversation, founder, member, other = seq(0x60, 16), seq(0x70, 16), seq(0x71, 20), seq(0x72, 64)
    device, head = seq(0x80, 16), seq(0x90, 16)
    first = structures.membership_entry(
        conversation, 0, bytes(64), founder, device, 0, 3, head, 1_800_000_000_000,
        [structures.membership_change(1, founder, 1), structures.membership_change(1, member, 0),
         structures.membership_change(1, other, 1)])
    signature = seq(0x0E, 4691)
    first_hash = structures.membership_entry_hash(first, signature)
    second = structures.membership_entry(
        conversation, 1, first_hash, founder, device, 0, 4, seq(0x91, 16), 1_800_000_000_005,
        [structures.membership_change(2, member, 0), structures.membership_change(3, other, 0)])
    return {
        "conversation_id": conversation, "founder": founder, "member": member, "other": other,
        "signer_device_id": device, "signer_head": head, "signer_head_2": seq(0x91, 16),
        "signature_rule": "4691 bytes counting up from 0e",
        "first": first, "first_entry_hash": first_hash, "second": second,
    }


def history_vector():
    binding = dict(account_id=seq(0x30, 16), conversation_id=seq(0x10, 16), message_id=seq(0x20, 16),
                   sender_account_id=seq(0x31, 16), sender_device_id=seq(0x40, 16), content_hash=seq(0x00, 64))
    hk1, hk2, key = seq(0xD0, 32), seq(0xE0, 32), seq(0x60, 32)
    return {
        **binding, "history_key_1": hk1, "history_key_2": hk2, "content_key": key,
        "capsule": history.wrap(hk1, 1, seq(0x51, 12), key, **binding),
        "check_2": history.check(binding["account_id"], hk2),
        "link_1": history.link(binding["account_id"], 1, hk2, hk1, seq(0x52, 12)),
        "rotation_transfer": history.rotation_transfer(binding["account_id"], 2, hk1, hk2, seq(0x53, 12)),
    }


def file_vector():
    head = files.header(seq(0x11, 16), seq(0x21, 32))
    key, data = seq(0xF0, 32), seq(0, 70000)
    com, chunks, chunk_list, file_hash = files.encrypt(key, head, data)
    return {
        "file_key": key, "header": head, "data_length": len(data),
        "data_rule": "byte i is i mod 256", "commitment": com,
        "chunk_lengths": [len(chunk) for chunk in chunks],
        "chunk_list": chunk_list, "file_hash": file_hash,
    }


def build() -> str:
    vectors = {
        "protocol": "EC-PQAI version 1, draft 1",
        "padding": padding_vectors(),
        "content": content_vector(),
        "session": session_vector(),
        "structures": structures_vector(),
        "packet": packet_vector(),
        "device_list": device_list_vector(),
        "membership": membership_vector(),
        "history": history_vector(),
        "file": file_vector(),
    }
    return json.dumps(hexed(vectors), indent=2) + "\n"


if __name__ == "__main__":
    target = Path(__file__).parent / "vectors" / "ec-pqai-v1.json"
    if "--check" in sys.argv:
        sys.exit(0 if target.read_text() == build() else "vectors are out of date")
    target.write_text(build())
