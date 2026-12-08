import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ecpqai import content, files, history, packets, session, structures
from ecpqai.encoding import frame, label, u32
from ecpqai.padding import pad, padme, unpad
from ecpqai.primitives import kdf


def fill(byte: int, length: int) -> bytes:
    return bytes([byte]) * length


HEADER = content.MessageHeader(
    conversation_id=fill(1, 16), message_id=fill(2, 16),
    sender_account_id=fill(3, 16), sender_device_id=fill(4, 16),
    retention=0, nonce=fill(5, 12),
)
KEY = fill(7, 32)


class Encoding(unittest.TestCase):
    def test_frame_prefixes_each_part(self):
        self.assertEqual(frame(b"ab", b""), u32(2) + b"ab" + u32(0))

    def test_label(self):
        self.assertEqual(label("setup"), b"EC-PQAI v1 setup")


class Kdf(unittest.TestCase):
    def test_matches_an_independent_hkdf(self):
        expected = HKDF(hashes.SHA512(), 100, fill(9, 20), b"info").derive(fill(8, 40))
        self.assertEqual(kdf(fill(9, 20), fill(8, 40), b"info", 100), expected)


class Padding(unittest.TestCase):
    def test_buckets(self):
        for n, padded in ((64, 64), (100, 104), (1000, 1024), (4096, 4096), (65537, 67584)):
            self.assertEqual(padme(n), padded)

    def test_overhead_is_bounded(self):
        for n in range(64, 20000, 7):
            self.assertLessEqual(padme(n), n * 1.12)

    def test_round_trip(self):
        for size in (0, 1, 59, 60, 61, 500, 70000):
            data = fill(6, size)
            self.assertEqual(unpad(pad(data)), data)
            self.assertGreaterEqual(len(pad(data)), 64)

    def test_rejects_altered_padding(self):
        padded = bytearray(pad(b"hello"))
        padded[-1] = 1
        with self.assertRaises(ValueError):
            unpad(bytes(padded))

    def test_rejects_a_length_from_another_bucket(self):
        with self.assertRaises(ValueError):
            unpad(pad(b"hello") + bytes(64))


class Content(unittest.TestCase):
    def setUp(self):
        self.body = content.encode_content(1, 1_800_000_000_000, b"hello")
        self.com, self.ciphertext = content.encrypt(KEY, HEADER, self.body)

    def test_round_trip(self):
        self.assertEqual(content.decrypt(KEY, HEADER, self.com, self.ciphertext), self.body)

    def test_another_key_fails_on_the_commitment(self):
        with self.assertRaisesRegex(ValueError, "commitment"):
            content.decrypt(fill(8, 32), HEADER, self.com, self.ciphertext)

    def test_header_is_bound(self):
        other = content.MessageHeader(**{**HEADER.__dict__, "retention": 1})
        with self.assertRaises(ValueError):
            content.decrypt(KEY, other, self.com, self.ciphertext)

    def test_content_hash_covers_everything(self):
        base = content.content_hash(HEADER, self.com, self.ciphertext)
        other = content.MessageHeader(**{**HEADER.__dict__, "message_id": fill(9, 16)})
        self.assertNotEqual(base, content.content_hash(other, self.com, self.ciphertext))
        self.assertNotEqual(base, content.content_hash(HEADER, fill(0, 32), self.ciphertext))
        self.assertNotEqual(base, content.content_hash(HEADER, self.com, self.ciphertext + b"\x00"))


class Session(unittest.TestCase):
    def setUp(self):
        self.th = session.setup_transcript(b"header", b"account", fill(1, 16), fill(2, 32))
        self.keys = session.setup_keys(self.th, fill(3, 32), fill(4, 32), fill(5, 32), b"claims")

    def test_every_secret_matters(self):
        for position in range(3):
            secrets = [fill(3, 32), fill(4, 32), fill(5, 32)]
            secrets[position] = fill(6, 32)
            changed = session.setup_keys(self.th, *secrets, b"claims")
            self.assertNotEqual(changed["root"], self.keys["root"])
            self.assertNotEqual(changed["seal_key"], self.keys["seal_key"])

    def test_claims_and_psk_change_the_root(self):
        base = self.keys["root"]
        self.assertNotEqual(session.setup_keys(self.th, fill(3, 32), fill(4, 32), fill(5, 32), b"other")["root"], base)
        self.assertNotEqual(
            session.setup_keys(self.th, fill(3, 32), fill(4, 32), fill(5, 32), b"claims", fill(9, 32))["root"], base)

    def test_secrets_cannot_be_shifted_between_positions(self):
        a = session.setup_keys(self.th, b"ab", b"c", b"d", b"claims")
        b = session.setup_keys(self.th, b"a", b"bc", b"d", b"claims")
        self.assertNotEqual(a["root"], b["root"])

    def test_epochs_chain(self):
        sid = self.keys["sid"]
        r0, ck0 = session.epoch(self.keys["root"], b"", sid, 0, self.th)
        step = session.step_transcript(sid, 1, b"step")
        r1, ck1 = session.epoch(r0, session.step_secret(fill(1, 32), fill(2, 32)), sid, 1, step)
        self.assertEqual(len(r1), 32)
        self.assertNotEqual((r0, ck0), (r1, ck1))
        other, _ = session.epoch(fill(0, 32), session.step_secret(fill(1, 32), fill(2, 32)), sid, 1, step)
        self.assertNotEqual(other, r1)

    def test_message_keys_advance(self):
        _, ck = session.epoch(self.keys["root"], b"", self.keys["sid"], 0, self.th)
        seen = set()
        for _ in range(5):
            seen.add(session.message_key(ck))
            ck = session.next_chain_key(ck)
        self.assertEqual(len(seen), 5)


class Structures(unittest.TestCase):
    def owner(self, days):
        return structures.Owner(fill(1, 16), fill(2, 16), 1, 1000, 1000 + days * structures.DAY)

    def test_sizes(self):
        receive = structures.receive_key(self.owner(14), bytes(32), bytes(1568))
        setup = structures.setup_key(self.owner(90), bytes(32), bytes(1568), bytes(21520))
        self.assertEqual(len(receive), 2 + 4 + 16 + 16 + 4 + 8 + 8 + 32 + 1568)
        self.assertEqual(len(setup), len(receive) + 21520)
        header = structures.setup_header(bytes(32), bytes(32), bytes(32), bytes(1568), bytes(21696), 0, 0, bytes(12))
        self.assertEqual(len(header), 23384)

    def test_lifetimes_are_bounded(self):
        with self.assertRaises(ValueError):
            structures.receive_key(self.owner(15), bytes(32), bytes(1568))
        with self.assertRaises(ValueError):
            structures.setup_key(self.owner(91), bytes(32), bytes(1568), bytes(21520))
        with self.assertRaises(ValueError):
            structures.receive_key(self.owner(0), bytes(32), bytes(1568))

    def test_identifiers_separate_the_two_kinds(self):
        encoded = structures.receive_key(self.owner(14), bytes(32), bytes(1568))
        self.assertNotEqual(structures.receive_key_id(encoded), structures.setup_key_id(encoded))

    def test_purpose_separates_signatures(self):
        self.assertNotEqual(structures.signature_transcript(b"setup", b"m"),
                            structures.signature_transcript(b"setup key", b"m"))


class DeviceLists(unittest.TestCase):
    def test_suites_have_one_encoding(self):
        self.assertEqual(structures.suites([1, 2]), bytes([2, 0, 1, 0, 2]))
        for bad in ([], [2, 1], [1, 1], list(range(1, 10))):
            with self.assertRaises(ValueError):
                structures.suites(bad)

    def test_verification_code(self):
        a, b = fill(1, 64), fill(2, 64)
        code = structures.verification_code(a, b)
        self.assertEqual(len(code), 60)
        self.assertTrue(code.isdigit())
        self.assertEqual(code, structures.verification_code(b, a))


class Packets(unittest.TestCase):
    def test_sizes(self):
        sid, key = fill(1, 16), fill(2, 32)
        plain = packets.build(key, packets.header(sid, 0, 0), fill(3, 64), fill(4, 12), 1, bytes(33))
        self.assertEqual(len(plain), 79)
        step = packets.step(bytes(32), bytes(32), bytes(1568))
        self.assertEqual(len(packets.header(sid, 1, 0, step_=(3, step))) - 17, 1637)
        deep = packets.step(bytes(32), bytes(32), bytes(1568), bytes(32), bytes(21696))
        self.assertEqual(len(packets.header(sid, 1, 0, step_=(3, deep))) - 17, 23365)
        self.assertEqual(len(packets.state(0, 0, bytes(16), 0, 0, bytes(16), bytes(8))), 56)

    def test_round_trip_and_binding(self):
        sid, key = fill(1, 16), fill(2, 32)
        packet = packets.build(key, packets.header(sid, 2, 7), fill(3, 64), fill(4, 12), 3, b"data")
        self.assertEqual(packets.read(key, packet, 17, fill(3, 64)), (3, b"data"))
        with self.assertRaises(InvalidTag):
            packets.read(key, packet, 17, fill(5, 64))
        moved = bytes([packet[0] | packets.DETACHED]) + packet[1:]
        with self.assertRaises(InvalidTag):
            packets.read(key, moved, 17, fill(3, 64))


class History(unittest.TestCase):
    BINDING = dict(account_id=b"account", conversation_id=fill(1, 16), message_id=fill(2, 16),
                   sender_account_id=b"sender", sender_device_id=fill(3, 16), content_hash=fill(4, 64))

    def test_capsule_round_trip_and_size(self):
        capsule = history.wrap(fill(5, 32), 3, fill(6, 12), KEY, **self.BINDING)
        self.assertEqual(len(capsule), 64)
        self.assertEqual(history.unwrap(fill(5, 32), capsule, **self.BINDING), KEY)

    def test_capsule_is_bound_to_each_field(self):
        capsule = history.wrap(fill(5, 32), 3, fill(6, 12), KEY, **self.BINDING)
        for field in self.BINDING:
            with self.assertRaises(InvalidTag):
                history.unwrap(fill(5, 32), capsule, **{**self.BINDING, field: self.BINDING[field] + b"x"})

    def test_link_and_rotation(self):
        old, new = fill(1, 32), fill(2, 32)
        record = history.link(b"account", 4, new, old, fill(3, 12))
        self.assertEqual(history.open_link(b"account", 4, new, record), old)
        transfer = history.rotation_transfer(b"account", 5, old, new, fill(4, 12))
        self.assertEqual(history.open_rotation_transfer(b"account", old, transfer), (5, new))
        with self.assertRaises(InvalidTag):
            history.open_rotation_transfer(b"account", fill(9, 32), transfer)


class Files(unittest.TestCase):
    def round_trip(self, size: int):
        data = bytes(i % 251 for i in range(size))
        head = files.header(fill(1, 16), fill(2, 32))
        com, chunks, chunk_list, file_hash = files.encrypt(KEY, head, data)
        self.assertEqual(files.decrypt(KEY, head, com, chunks, chunk_list, file_hash), data)
        return head, com, chunks, chunk_list, file_hash

    def test_sizes(self):
        for size in (0, 1, 65527, 65528, 65529, 200_000):
            self.round_trip(size)

    def test_reordered_or_truncated_chunks_fail(self):
        head, com, chunks, chunk_list, file_hash = self.round_trip(200_000)
        swapped = [chunks[1], chunks[0]] + chunks[2:]
        with self.assertRaises(ValueError):
            files.decrypt(KEY, head, com, swapped, chunk_list, file_hash)
        with self.assertRaises((ValueError, InvalidTag)):
            files.decrypt(KEY, head, com, chunks[:-1], chunk_list[:-32], file_hash)

    def test_a_replaced_file_fails_on_the_hash(self):
        head, com, _, _, file_hash = self.round_trip(1000)
        _, chunks, chunk_list, _ = files.encrypt(KEY, head, b"another file")
        with self.assertRaisesRegex(ValueError, "file hash"):
            files.decrypt(KEY, head, com, chunks, chunk_list, file_hash)


if __name__ == "__main__":
    unittest.main()
