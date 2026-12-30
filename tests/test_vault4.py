"""VAULT4 library tests. Synthetic data only."""
import base64
import json
import unittest
from unittest.mock import patch

from src.vault import VaultError
from src.vault4 import entries, keys, layout

FAST = keys.KdfParams(memory_kib=19_456, iterations=2)
PHRASE = "pelican lantern canyon frost"
SALT = bytes(range(16))
MK = bytes(range(32))
ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')
# Known answers, computed with independent implementations (the reference Argon2
# library, an HMAC-based HKDF and a second AES-GCM) when the plan was written.
STRETCH_KAT = "a3acf7a360459b7199d2230d148e59d7a1ea1444e4a91222164f9d4033d19267"
CONTENT_KAT = "24ba69391decf868a2d00842ab029b1fb85b0caa2ea8aaa895463b12c002cda4"
SERVER_AUTH_KAT = "89ee539470b0c9076daf6bfb16841bed41a768d93c0661509abe753a20cddab1"
SEAL_KAT = "a1f5921e3add0f0fb38df93466db5aea8561ff8ef06947"
WRAP_KAT = ("61d9a6b1ff970defe90e856fc87645a1adfebbea67c9bd4c0e0c9ad353f40479"
            "d892d379541c33bfc653ace2330e9641")
SLOT = layout.Slot(FAST, SALT, bytes(12), bytes(48))
HEADER = layout.Header("ab" * 16, "cd" * 16, 1, SLOT)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


class Keys(unittest.TestCase):
    def test_normalize_makes_composed_and_decomposed_equal(self):
        composed, decomposed = "canci\u00f3n de cuna larga", "cancio\u0301n de cuna larga"
        self.assertNotEqual(composed, decomposed)
        self.assertEqual(keys.normalize(composed), keys.normalize(decomposed))
        self.assertEqual(keys.normalize(composed), composed.encode("utf-8"))
        self.assertEqual(keys.normalize("\uff21\ufb01"), b"Afi")  # compatibility forms fold too
        self.assertEqual(keys.stretch(composed, SALT, FAST), keys.stretch(decomposed, SALT, FAST))

    def test_normalize_rejects_non_text_empty_and_unencodable(self):
        for bad in (None, b"bytes", "", 7, "\ud800"):
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                keys.normalize(bad)

    def test_stretch_known_answer(self):
        self.assertEqual(keys.stretch(PHRASE, SALT, FAST).hex(), STRETCH_KAT)
        self.assertNotEqual(keys.stretch(PHRASE, bytes(16), FAST).hex(), STRETCH_KAT)
        self.assertNotEqual(keys.stretch(PHRASE, SALT, keys.KdfParams(19_456, 3)).hex(), STRETCH_KAT)
        self.assertNotEqual(keys.stretch(PHRASE, SALT, keys.KdfParams(19_460, 2)).hex(), STRETCH_KAT)

    def test_params_outside_range_rejected_before_deriving(self):
        bad = [keys.KdfParams(19_455, 2), keys.KdfParams(1_048_577, 2), keys.KdfParams(19_456, 1),
               keys.KdfParams(19_456, 17), keys.KdfParams(19_456, 2, 2), keys.KdfParams(True, 2),
               keys.KdfParams("65536", 3)]
        with patch("src.vault4.keys.Argon2id") as argon:
            for params in bad:
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    params.check()
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    keys.stretch(PHRASE, SALT, params)
            for salt in (b"short", bytes(17), "0123456789abcdef", None):
                with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                    keys.stretch(PHRASE, salt, FAST)
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                keys.stretch("", SALT, FAST)
            argon.assert_not_called()
        for good in (keys.KdfParams(), FAST, keys.KdfParams(1_048_576, 16)):
            self.assertIs(good.check(), good)

    def test_derive_known_answers_and_separation(self):
        self.assertEqual(keys.derive(MK, b"content", bytes(32)).hex(), CONTENT_KAT)
        self.assertEqual(keys.server_auth(MK).hex(), SERVER_AUTH_KAT)
        self.assertEqual(keys.server_auth(MK), keys.derive(MK, b"server-auth"))
        self.assertNotEqual(keys.derive(MK, b"content", bytes([1]) * 32).hex(), CONTENT_KAT)
        self.assertNotEqual(keys.derive(bytes(32), b"content", bytes(32)).hex(), CONTENT_KAT)
        for key in (b"short", bytes(33), None, "k" * 32):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.derive(key, b"content")
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.server_auth(key)

    def test_seal_known_answer_round_trip_and_authentication(self):
        key, nonce = bytes([9]) * 32, bytes([3]) * 12
        sealed = keys.seal(key, nonce, b"payload", b"aad")
        self.assertEqual(sealed.hex(), SEAL_KAT)
        self.assertEqual(keys.unseal(key, nonce, sealed, b"aad"), b"payload")
        self.assertEqual(keys.unseal(key, nonce, keys.seal(key, nonce, b"", b""), b""), b"")
        for args in ((bytes(32), nonce, sealed, b"aad"), (key, bytes(12), sealed, b"aad"),
                     (key, nonce, sealed, b"other"), (key, nonce, sealed[:-1], b"aad"),
                     (key, nonce, b"", b"aad")):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                keys.unseal(*args)
        for bad_key, bad_nonce in ((b"short", nonce), (bytes(33), nonce), (None, nonce), ("k" * 32, nonce),
                                   (key, b"short"), (key, bytes(13)), (key, None)):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.seal(bad_key, bad_nonce, b"x", b"")
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                keys.unseal(bad_key, bad_nonce, bytes(16), b"")

    def test_wrap_known_answer_round_trip_and_binding(self):
        slot_key, nonce = bytes([7]) * 32, bytes(12)
        aad = keys.slot_aad("00" * 16, "11" * 16)
        self.assertEqual(aad, b"securepass/v4/slot" + bytes(16) + bytes([0x11]) * 16)
        wrapped = keys.wrap(slot_key, MK, nonce, aad)
        self.assertEqual(wrapped.hex(), WRAP_KAT)
        self.assertEqual(len(wrapped), 48)
        self.assertEqual(keys.unwrap(slot_key, wrapped, nonce, aad), MK)
        for args in ((bytes([8]) * 32, wrapped, nonce, aad),
                     (slot_key, wrapped, nonce, keys.slot_aad("00" * 16, "22" * 16)),
                     (slot_key, wrapped[:-1] + bytes([wrapped[-1] ^ 1]), nonce, aad)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                keys.unwrap(*args)
        # A wrapped key has one size only, so a crafted blob cannot be valid under many keys.
        for blob in (wrapped[:-1], wrapped + b"\x00", b"", None):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                keys.unwrap(slot_key, blob, nonce, aad)
        with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
            keys.wrap(slot_key, b"short", nonce, aad)
        for ids in (("zz" * 16, "11" * 16), ("00" * 15, "11" * 16), ("00" * 16, "11" * 17), (None, "11" * 16)):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                keys.slot_aad(*ids)


class Entries(unittest.TestCase):
    def test_new_entry_has_id_and_timestamp(self):
        entry = entries.new_entry(**ITEM, now=1_800_000_000, rng=lambda n: bytes(n))
        self.assertEqual(entry, dict(ITEM, id="00" * 16, updated=1_800_000_000))
        self.assertNotEqual(entries.new_entry(**ITEM)["id"], entries.new_entry(**ITEM)["id"])
        self.assertRegex(entries.new_entry(**ITEM)["id"], "^[0-9a-f]{32}$")
        self.assertIs(type(entries.new_entry(**ITEM)["updated"]), int)
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            entries.new_entry("", "demo", "secret")

    def test_check_entry_rejects_every_malformed_shape(self):
        good = entries.new_entry(**ITEM, now=1)
        self.assertEqual(entries.check_entry(good), good)
        for updated in (0, entries.MAX_INT):
            self.assertEqual(entries.check_entry(dict(good, updated=updated))["updated"], updated)
        bad = [None, [], dict(good, extra="x"), {k: v for k, v in good.items() if k != "id"},
               dict(good, site=""), dict(good, password=None), dict(good, username=5), dict(good, site="\ud800"),
               dict(good, id="XYZ"), dict(good, id="AB" * 16), dict(good, id="0" * 31), dict(good, id=None),
               dict(good, updated=-1), dict(good, updated=True), dict(good, updated=1.5),
               dict(good, updated=entries.MAX_INT + 1)]
        for entry in bad:
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                entries.check_entry(entry)

    def test_check_entries_rejects_duplicates_and_non_lists(self):
        one, two = entries.new_entry(**ITEM, now=1), entries.new_entry(**ITEM, now=2)
        given = [one, two]
        checked = entries.check_entries(given)
        self.assertEqual(checked, given)
        self.assertIsNot(checked, given)
        self.assertEqual(entries.check_entries([]), [])
        for value in ([one, dict(one)], {"entries": []}, (one,), "x", None):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                entries.check_entries(value)
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            entries.check_entries([one, dict(two, extra=1)])


class Layout(unittest.TestCase):
    def test_header_round_trip_is_compact_sorted_ascii(self):
        raw = layout.encode_header(HEADER)
        self.assertEqual(layout.decode_header(raw), HEADER)
        self.assertEqual(raw, canonical(json.loads(raw)))
        self.assertEqual(json.loads(raw),
                         dict(v=4, vault_id="ab" * 16, key_id="cd" * 16, revision=1,
                              slot=dict(kdf="argon2id", m=19_456, t=2, p=1, salt=base64.b64encode(SALT).decode(),
                                        nonce=base64.b64encode(bytes(12)).decode(),
                                        wrapped=base64.b64encode(bytes(48)).decode())))

    def test_decode_header_rejects_malformed(self):
        raw = layout.encode_header(HEADER)

        def variant(**changes):
            value = json.loads(raw)
            for key, new in changes.items():
                target, _, leaf = key.rpartition("__")
                (value[target] if target else value)[leaf] = new
            return canonical(value)

        self.assertEqual(variant(), raw)
        bad = [b"", b"not json", b"[]", b"\xff\xfe", "text", None, json.dumps(json.loads(raw)).encode("utf-16"),
               variant(v=3), variant(v=True), variant(extra=1), variant(vault_id="AB" * 16),
               variant(key_id="ab" * 15), variant(vault_id=None), variant(revision=0), variant(revision=True),
               variant(revision=2**53), variant(revision="1"), variant(slot=[]), variant(slot__kdf="pbkdf2"),
               variant(slot__extra=1), variant(slot__salt="!!!"), variant(slot__salt=7),
               variant(slot__salt=base64.b64encode(bytes(15)).decode()),
               variant(slot__nonce=base64.b64encode(bytes(11)).decode()),
               variant(slot__wrapped=base64.b64encode(bytes(47)).decode()),
               variant(slot__wrapped=base64.b64encode(bytes(49)).decode())]
        for value in bad:
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.decode_header(value)
        for value in (variant(slot__m=1024), variant(slot__m=2**40), variant(slot__t=1), variant(slot__p=4)):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                layout.decode_header(value)

    def test_decode_header_accepts_only_canonical_bytes(self):
        raw = layout.encode_header(HEADER)
        good = json.loads(raw)
        reordered = json.dumps(dict(reversed(list(good.items()))), separators=(",", ":")).encode()
        self.assertEqual(json.loads(reordered), good)
        for value in (json.dumps(good).encode(), reordered, raw + b"\n", b" " + raw, raw[:-1] + b',"v":4}',
                      raw.replace(b'"revision":1', b'"revision":1.0'),
                      raw.replace(b'"revision":1', b'"revision":1e0'),
                      raw.replace(b'"argon2id"', b'"\\u0061rgon2id"')):
            self.assertNotEqual(value, raw)
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.decode_header(value)

    def test_encode_header_refuses_what_decode_rejects(self):
        def header(**changes):
            return layout.Header(**dict(dict(vault_id="ab" * 16, key_id="cd" * 16, revision=1, slot=SLOT), **changes))

        self.assertEqual(layout.encode_header(header()), layout.encode_header(HEADER))
        top = header(revision=entries.MAX_INT)
        self.assertEqual(layout.decode_header(layout.encode_header(top)), top)
        for bad in (header(revision=0), header(revision=entries.MAX_INT + 1), header(revision=True),
                    header(vault_id="AB" * 16), header(key_id="cd" * 15), header(vault_id=None),
                    header(slot=layout.Slot(FAST, bytes(15), bytes(12), bytes(48))),
                    header(slot=layout.Slot(FAST, SALT, bytes(11), bytes(48))),
                    header(slot=layout.Slot(FAST, SALT, bytes(12), bytes(47))),
                    header(slot=layout.Slot(FAST, "not bytes", bytes(12), bytes(48))),
                    header(slot=None)):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.encode_header(bad)
        with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
            layout.encode_header(header(slot=layout.Slot(keys.KdfParams(1024, 2), SALT, bytes(12), bytes(48))))

    def test_pack_unpack_round_trip_and_aad(self):
        parts = layout.Parts(b'{"v":4}', bytes(32), bytes(12), bytes(16))
        data = layout.pack(parts)
        self.assertEqual(data[:12], b"[VAULT4]" + (7).to_bytes(4, "big"))
        self.assertEqual(len(data), 12 + 7 + 32 + 12 + 16)
        self.assertEqual(layout.unpack(data), parts)
        self.assertEqual(parts.aad, data[:19])
        self.assertEqual(layout.aad(b'{"v":4}'), data[:19])

    def test_pack_and_unpack_reject_bad_shapes(self):
        data = layout.pack(layout.Parts(b'{"v":4}', bytes(32), bytes(12), bytes(16)))
        bad = [b"", b"[VAULT4]", data[:-1], data[:30], b"[VAULT3]" + data[8:], b"\x00" * 200,
               b"[VAULT4]" + (0).to_bytes(4, "big") + data[12:],
               b"[VAULT4]" + (4097).to_bytes(4, "big") + bytes(5000),
               b"[VAULT4]" + (2**31).to_bytes(4, "big") + data[12:],
               data + bytes(layout.MAX_BYTES), "text", None, bytearray(data)]
        for value in bad:
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.unpack(value)
        for parts in (layout.Parts(bytes(4097), bytes(32), bytes(12), bytes(16)),
                      layout.Parts(b"", bytes(32), bytes(12), bytes(16)),
                      layout.Parts(b"{}", bytes(31), bytes(12), bytes(16)),
                      layout.Parts(b"{}", bytes(32), bytes(11), bytes(16)),
                      layout.Parts(b"{}", bytes(32), bytes(12), bytes(15)),
                      layout.Parts("{}", bytes(32), bytes(12), bytes(16))):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                layout.pack(parts)
