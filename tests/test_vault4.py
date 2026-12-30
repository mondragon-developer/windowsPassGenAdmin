"""VAULT4 library tests. Synthetic data only."""
import base64
import itertools
import json
import os
import unittest
from unittest.mock import patch

from src import vault, vault4
from src.vault import VaultError
from src.vault4 import codec, entries, keys, layout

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
NEXT = "cobalt meadow pebble evening"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def make(count=2):
    return [entries.new_entry(**dict(ITEM, site=f"site{i}.example.invalid"), now=100 + i) for i in range(count)]


def numbered():
    """A stand-in rng whose n-th call returns bytes of value n, to show which draw went where."""
    calls = itertools.count()
    return lambda size: bytes([next(calls)]) * size


def reheadered(data, **changes):
    """The same file with header fields rewritten canonically and nothing else changed."""
    parts = layout.unpack(data)
    header = json.loads(parts.header)
    for key, new in changes.items():
        target, _, leaf = key.rpartition("__")
        (header[target] if target else header)[leaf] = new
    return layout.pack(layout.Parts(canonical(header), parts.content_salt, parts.nonce, parts.ciphertext))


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


class Codec(unittest.TestCase):
    def setUp(self):
        self.items = make()
        self.data = codec.create(self.items, PHRASE, params=FAST)
        self.opened = codec.open_with_passphrase(self.data, PHRASE)

    def sealed(self, payload):
        """An authentic file for this vault whose decrypted payload is `payload`."""
        parts = layout.unpack(self.data)
        salt, nonce = os.urandom(32), os.urandom(12)
        key = keys.derive(self.opened.master_key, b"content", salt)
        return layout.pack(layout.Parts(parts.header, salt, nonce, keys.seal(key, nonce, payload, parts.aad)))

    def test_create_and_open(self):
        self.assertTrue(self.data.startswith(b"[VAULT4]"))
        self.assertEqual(self.opened.entries, self.items)
        self.assertEqual(self.opened.header.revision, 1)
        self.assertEqual(self.opened.header.slot.params, FAST)
        self.assertEqual(codec.peek(self.data), self.opened.header)
        again = codec.open_with_key(self.data, self.opened.master_key)
        self.assertEqual((again.entries, again.header, again.master_key),
                         (self.items, self.opened.header, self.opened.master_key))
        self.assertIsNot(again.entries, self.opened.entries)
        self.assertEqual(codec.open_with_passphrase(codec.create([], PHRASE, params=FAST), PHRASE).entries, [])
        other = codec.create(self.items, PHRASE, params=FAST)
        self.assertNotEqual(other, self.data)
        self.assertNotEqual(codec.peek(other).vault_id, self.opened.header.vault_id)
        self.assertEqual(codec.peek(codec.create([], PHRASE)).slot.params, vault4.KdfParams(65_536, 3, 1))

    def test_public_names(self):
        for name in ("Opened", "create", "open_with_passphrase", "open_with_key", "peek", "save",
                     "change_passphrase", "rotate"):
            self.assertIs(getattr(vault4, name), getattr(codec, name), name)
        self.assertIs(vault4.KdfParams, keys.KdfParams)
        self.assertIs(vault4.server_auth, keys.server_auth)
        self.assertIs(vault4.new_entry, entries.new_entry)
        self.assertEqual(vault4.PREFIX, b"[VAULT4]")

    def test_plaintext_never_appears_in_file_or_repr(self):
        for secret in (ITEM["password"].encode(), b"example.invalid", self.opened.master_key):
            self.assertNotIn(secret, self.data)
        for text in (repr(self.opened), str(self.opened)):
            self.assertNotIn(self.opened.master_key.hex(), text)
            self.assertNotIn(str(self.opened.master_key), text)
            self.assertNotIn(ITEM["password"], text)

    def test_wrong_secret_and_tampering_fail_without_detail(self):
        def flipped(index):
            return self.data[:index] + bytes([self.data[index] ^ 1]) + self.data[index + 1:]

        header_end = 12 + int.from_bytes(self.data[8:12], "big")
        for bad in (flipped(header_end + 5), flipped(header_end + 40), flipped(header_end + 50),
                    flipped(len(self.data) - 1)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_key(bad, self.opened.master_key)
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_passphrase(bad, PHRASE)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(self.data, NEXT)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_key(self.data, bytes(32))
        for key in (b"short", bytes(33), None, "k" * 32):
            with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                codec.open_with_key(self.data, key)
        for phrase in ("", None, b"bytes"):
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                codec.open_with_passphrase(self.data, phrase)

    def test_header_changes_are_detected(self):
        # Each rewrite leaves a well-formed header, so only authentication can catch it.
        for forged in (reheadered(self.data, revision=9), reheadered(self.data, vault_id="ef" * 16),
                       reheadered(self.data, key_id="ef" * 16)):
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_key(forged, self.opened.master_key)
            with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                codec.open_with_passphrase(forged, PHRASE)
        self.assertEqual(codec.peek(reheadered(self.data, revision=9)).revision, 9)

    def test_hostile_parameters_never_reach_argon2(self):
        with patch("src.vault4.keys.Argon2id") as argon:
            for hostile in (reheadered(self.data, slot__m=2**40), reheadered(self.data, slot__t=10**6),
                            reheadered(self.data, slot__p=64)):
                for opener in (codec.peek, lambda data: codec.open_with_passphrase(data, PHRASE)):
                    with self.assertRaisesRegex(VaultError, "Unsupported key settings"):
                        opener(hostile)
            argon.assert_not_called()

    def test_other_formats_and_garbage_raise_vault_error(self):
        old = vault.encode([dict(site="a.example.invalid", username="u", password="p")], PHRASE)
        openers = (codec.peek, lambda data: codec.open_with_passphrase(data, PHRASE),
                   lambda data: codec.open_with_key(data, self.opened.master_key))
        for value in (old, b"", b"[VAULT4]", self.data[:40], b"\x00" * 64, None, "text"):
            for opener in openers:
                with self.assertRaisesRegex(VaultError, "Invalid vault"):
                    opener(value)

    def test_authentic_but_malformed_payload_is_rejected(self):
        one, two = self.items

        def opened(payload):
            return codec.open_with_key(self.sealed(payload), self.opened.master_key)

        self.assertEqual(opened(json.dumps({"entries": self.items}).encode()).entries, self.items)
        # A JSON parser keeps the last of two equal keys and drops the other without a word.
        repeated_key = ('{"entries":[{"id":"%s","id":"%s","site":"a","username":"b","password":"c","updated":1}]}'
                        % (one["id"], one["id"])).encode()
        for payload in (b"not json", b"[]", b"{}", b'{"items":[]}', b'{"entries":[],"extra":1}', b'{"entries":"x"}',
                        b'{"entries":{}}', b"\xff\xfe", json.dumps({"entries": self.items}).encode("utf-16"),
                        b'{"entries":[],"entries":[]}', repeated_key,
                        json.dumps({"entries": [one, one]}).encode()):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                opened(payload)
        for member in (dict(one, extra=1), {k: v for k, v in one.items() if k != "id"}, dict(two, updated=1.5), "x"):
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                opened(json.dumps({"entries": [one, member]}).encode())

    def test_invalid_entries_are_refused_on_write(self):
        duplicate = [self.items[0], dict(self.items[0])]
        for write in (lambda items: codec.create(items, PHRASE, params=FAST),
                      lambda items: codec.save(self.opened, items)):
            for items in (duplicate, tuple(self.items)):
                with self.assertRaisesRegex(VaultError, "Invalid vault"):
                    write(items)
            for items in ([dict(self.items[0], extra=1)], [dict(site="a", username="b", password="c")]):
                with self.assertRaisesRegex(VaultError, "Invalid entry"):
                    write(items)

    def test_payload_is_canonical_utf8_json(self):
        parts = layout.unpack(self.data)
        key = keys.derive(self.opened.master_key, b"content", parts.content_salt)
        payload = keys.unseal(key, parts.nonce, parts.ciphertext, parts.aad)
        self.assertEqual(payload, json.dumps({"entries": self.items}, ensure_ascii=False, sort_keys=True,
                                             separators=(",", ":")).encode("utf-8"))
        self.assertIn("₿".encode("utf-8"), payload)
        # The order of the keys inside an entry must not change the bytes written.
        shuffled = [dict(reversed(list(item.items()))) for item in self.items]
        self.assertEqual(codec.save(self.opened, shuffled, rng=numbered()),
                         codec.save(self.opened, self.items, rng=numbered()))

    def test_save_keeps_slot_and_key_and_bumps_revision(self):
        more = self.items + [entries.new_entry(**ITEM, now=500)]
        written = codec.save(self.opened, more)
        saved = codec.open_with_passphrase(written, PHRASE)
        self.assertEqual(saved.entries, more)
        self.assertEqual(saved.master_key, self.opened.master_key)
        self.assertEqual(saved.header.slot, self.opened.header.slot)
        self.assertEqual((saved.header.vault_id, saved.header.key_id),
                         (self.opened.header.vault_id, self.opened.header.key_id))
        self.assertEqual(saved.header.revision, 2)
        self.assertEqual(codec.open_with_key(codec.save(saved, []), saved.master_key).header.revision, 3)
        self.assertEqual(self.opened.entries, self.items)
        self.assertNotEqual(layout.unpack(written).content_salt, layout.unpack(self.data).content_salt)

    def test_change_passphrase_keeps_master_key(self):
        changed = codec.change_passphrase(self.opened, NEXT, params=FAST)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(changed, PHRASE)
        after = codec.open_with_passphrase(changed, NEXT)
        self.assertEqual((after.master_key, after.entries), (self.opened.master_key, self.items))
        self.assertEqual((after.header.vault_id, after.header.key_id, after.header.revision),
                         (self.opened.header.vault_id, self.opened.header.key_id, 2))
        self.assertNotEqual(after.header.slot.salt, self.opened.header.slot.salt)
        self.assertNotEqual(after.header.slot.wrapped, self.opened.header.slot.wrapped)
        self.assertEqual(vault4.server_auth(after.master_key), vault4.server_auth(self.opened.master_key))
        self.assertEqual(codec.open_with_key(changed, self.opened.master_key).entries, self.items)
        with self.assertRaisesRegex(VaultError, "Passphrase required"):
            codec.change_passphrase(self.opened, "", params=FAST)

    def test_rotate_replaces_master_key_and_key_id(self):
        rotated = codec.rotate(self.opened, PHRASE, params=FAST)
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_key(rotated, self.opened.master_key)
        after = codec.open_with_passphrase(rotated, PHRASE)
        self.assertNotEqual(after.master_key, self.opened.master_key)
        self.assertNotEqual(after.header.key_id, self.opened.header.key_id)
        self.assertEqual((after.header.vault_id, after.header.revision, after.entries),
                         (self.opened.header.vault_id, 2, self.items))
        self.assertNotEqual(vault4.server_auth(after.master_key), vault4.server_auth(self.opened.master_key))
        # The slot written before the rotation is bound to the old key id and opens nothing here.
        old_slot = json.loads(layout.unpack(self.data).header)["slot"]
        with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
            codec.open_with_passphrase(reheadered(rotated, slot=old_slot), PHRASE)

    def test_rng_draw_order_is_part_of_the_format(self):
        data = codec.create(self.items, PHRASE, params=FAST, rng=numbered())
        opened, parts = codec.open_with_passphrase(data, PHRASE), layout.unpack(data)
        self.assertEqual((opened.header.vault_id, opened.header.key_id, opened.master_key),
                         ("00" * 16, "01" * 16, bytes([2]) * 32))
        self.assertEqual((opened.header.slot.salt, opened.header.slot.nonce, parts.content_salt, parts.nonce),
                         (bytes([3]) * 16, bytes([4]) * 12, bytes([5]) * 32, bytes([6]) * 12))

        parts = layout.unpack(codec.save(opened, self.items, rng=numbered()))
        self.assertEqual((parts.content_salt, parts.nonce), (bytes(32), bytes([1]) * 12))

        changed = codec.change_passphrase(opened, NEXT, params=FAST, rng=numbered())
        header, parts = codec.peek(changed), layout.unpack(changed)
        self.assertEqual((header.slot.salt, header.slot.nonce, parts.content_salt, parts.nonce),
                         (bytes(16), bytes([1]) * 12, bytes([2]) * 32, bytes([3]) * 12))

        rotated = codec.rotate(opened, PHRASE, params=FAST, rng=numbered())
        after, parts = codec.open_with_passphrase(rotated, PHRASE), layout.unpack(rotated)
        self.assertEqual((after.header.key_id, after.master_key), ("00" * 16, bytes([1]) * 32))
        self.assertEqual((after.header.slot.salt, after.header.slot.nonce, parts.content_salt, parts.nonce),
                         (bytes([2]) * 16, bytes([3]) * 12, bytes([4]) * 32, bytes([5]) * 12))

    def test_revision_cannot_pass_the_browser_integer_limit(self):
        header = self.opened.header
        top = codec.Opened(self.opened.master_key,
                           layout.Header(header.vault_id, header.key_id, entries.MAX_INT, header.slot), self.items)
        for write in (lambda: codec.save(top, self.items), lambda: codec.change_passphrase(top, NEXT, params=FAST),
                      lambda: codec.rotate(top, PHRASE, params=FAST)):
            with self.assertRaisesRegex(VaultError, "Invalid vault"):
                write()

    def test_size_limit(self):
        huge = [entries.new_entry("s.example.invalid", "u", "x" * layout.MAX_BYTES, now=1)]
        with self.assertRaisesRegex(VaultError, "Vault size limit reached"):
            codec.create(huge, PHRASE, params=FAST)
        with self.assertRaisesRegex(VaultError, "Vault size limit reached"):
            codec.save(self.opened, huge)
