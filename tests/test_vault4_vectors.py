"""The committed vectors are the contract for every VAULT4 implementation."""
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from src import vault4
from src.vault import VaultError
from src.vault4 import codec, keys, layout

import vault4_vectors

PATH = Path(__file__).parent / "vectors" / "vault4.json"
ERRORS = dict(authenticate="Cannot authenticate", invalid="Invalid vault", settings="Unsupported key settings")
# name: (error, stage). The stage is the first step of reading that refuses the file:
# the framing, the header, the passphrase slot, the sealed content or the decrypted payload.
INVALID = {
    "wrong-passphrase": ("authenticate", "slot"),
    "ciphertext-bit-flipped": ("authenticate", "content"),
    "revision-rewritten": ("authenticate", "content"),
    "truncated": ("authenticate", "content"),
    "header-length-zero": ("invalid", "framing"),
    "vault3-prefix": ("invalid", "framing"),
    "header-not-canonical": ("invalid", "header"),
    "header-keys-reordered": ("invalid", "header"),
    "header-repeated-key": ("invalid", "header"),
    "header-revision-float": ("invalid", "header"),
    "header-base64-spare-bits": ("invalid", "header"),
    "header-id-uppercase": ("invalid", "header"),
    "header-unknown-field": ("invalid", "header"),
    "header-lanes-boolean": ("invalid", "header"),
    "header-epoch-zero": ("invalid", "header"),
    "header-epoch-not-safe": ("invalid", "header"),
    "header-revision-zero": ("invalid", "header"),
    "header-revision-not-safe": ("invalid", "header"),
    "header-memory-as-float": ("invalid", "header"),
    "header-memory-not-safe": ("invalid", "header"),
    "header-passes-negative": ("invalid", "header"),
    "header-misspelled-and-out-of-range": ("invalid", "header"),
    "memory-too-small": ("settings", "header"),
    "memory-above-ceiling": ("settings", "header"),
    "memory-too-large": ("settings", "header"),
    "iterations-too-low": ("settings", "header"),
    "iterations-above-ceiling": ("settings", "header"),
    "lanes-not-one": ("settings", "header"),
    "slot-vault-id-rewritten": ("authenticate", "slot"),
    "slot-key-id-rewritten": ("authenticate", "slot"),
    "slot-epoch-rewritten": ("authenticate", "slot"),
    "payload-repeated-key": ("invalid", "payload"),
    "payload-duplicate-ids": ("invalid", "payload"),
    "payload-unknown-field": ("invalid", "payload"),
    "payload-missing-field": ("invalid", "payload"),
    "payload-updated-fraction": ("invalid", "payload"),
    "payload-number-spelled-as-float": ("invalid", "payload"),
    "payload-empty-password": ("invalid", "payload"),
    "payload-invalid-utf8": ("invalid", "payload"),
    "payload-byte-order-mark": ("invalid", "payload"),
    "payload-whitespace": ("invalid", "payload"),
    "payload-keys-unsorted": ("invalid", "payload"),
    "payload-escaped-non-ascii": ("invalid", "payload"),
    "payload-lone-surrogate": ("invalid", "payload"),
    "payload-updated-negative": ("invalid", "payload"),
    "payload-updated-not-safe": ("invalid", "payload"),
    "payload-id-uppercase": ("invalid", "payload"),
    "payload-id-wrong-length": ("invalid", "payload"),
}


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(PATH.read_text(encoding="utf-8"))

    def opened(self, expected, data, phrases):
        """Open `data` with every phrase and compare it with one vector item or step."""
        for phrase in phrases:
            opened = codec.open_with_passphrase(data, phrase)
            header = opened.header
            self.assertEqual(opened.entries, expected["entries"])
            self.assertEqual(opened.master_key.hex(), expected["master_key"])
            self.assertEqual((header.key_id, header.epoch, header.revision),
                             (expected["key_id"], expected["epoch"], expected["revision"]))
        self.assertEqual(vault4.server_auth(opened.master_key).hex(), expected["server_auth"])
        self.assertEqual(keys.stretch(phrases[0], header.slot.salt, header.slot.params).hex(), expected["slot_key"])
        self.assertEqual(keys.content_key(opened.master_key, layout.unpack(data).content_salt).hex(),
                         expected["content_key"])
        return opened

    def test_committed_file_matches_generator(self):
        built = vault4_vectors.build()
        self.assertEqual(self.vectors, built)
        self.assertEqual(PATH.read_text(encoding="utf-8"), vault4_vectors.render(built))

    def test_shape(self):
        self.assertEqual((self.vectors["format"], self.vectors["version"]), ("VAULT4", 1))
        self.assertIn("fictitious", self.vectors["note"])
        self.assertEqual([v["name"] for v in self.vectors["valid"]], ["default-params", "unicode", "empty"])
        self.assertEqual([v["name"] for v in self.vectors["invalid"]], list(INVALID))
        self.assertEqual({v["name"]: (v["error"], v["stage"]) for v in self.vectors["invalid"]}, INVALID)
        first, second, third = self.vectors["valid"]
        self.assertEqual(first["params"], dict(m=65_536, t=3, p=1))
        self.assertEqual(second["params"], dict(m=19_456, t=2, p=1))
        self.assertEqual(second["passphrase_variants"],
                         ["cancio\u0301n de cuna larga", "\uff43anci\u00f3n\u3000de cuna larga"])
        # Only passphrases are normalized: entry text must come back exactly as it was stored.
        self.assertTrue(any("n\u0303" in entry["password"] for entry in second["entries"]))
        self.assertEqual((third["entries"], third["steps"], third["epoch"], third["revision"]), ([], [], 1, 1))
        saved, changed, rotated, resaved, rechanged = first["steps"]
        self.assertEqual([step["op"] for step in first["steps"]],
                         ["save", "change_passphrase", "rotate", "save", "change_passphrase"])
        # The revision counts writes inside an epoch, so a rotation starts it again at 1.
        self.assertEqual([step["revision"] for step in first["steps"]], [2, 3, 1, 2, 3])
        self.assertEqual([first["epoch"]] + [step["epoch"] for step in first["steps"]], [1, 1, 1, 2, 2, 2])
        self.assertEqual(len(saved["entries"]), len(first["entries"]) + 1)
        self.assertEqual((saved["master_key"], saved["key_id"]), (first["master_key"], first["key_id"]))
        self.assertNotEqual(changed["passphrase"], first["passphrase"])
        self.assertEqual((changed["master_key"], changed["key_id"]), (first["master_key"], first["key_id"]))
        self.assertNotEqual(rotated["master_key"], changed["master_key"])
        self.assertNotEqual(rotated["key_id"], changed["key_id"])
        self.assertNotEqual(rotated["server_auth"], changed["server_auth"])
        # Writing goes on after the rotation, under the new key.
        self.assertEqual(resaved["entries"], rotated["entries"][::-1])
        for later in (resaved, rechanged):
            self.assertEqual((later["master_key"], later["key_id"]), (rotated["master_key"], rotated["key_id"]))
        self.assertEqual(rechanged["passphrase"], first["passphrase"])
        self.assertNotEqual(rechanged["slot_key"], resaved["slot_key"])

    def test_valid_vectors_open_and_expose_expected_keys(self):
        for vector in self.vectors["valid"]:
            with self.subTest(vector["name"]):
                data = base64.b64decode(vector["file"])
                opened = self.opened(vector, data, [vector["passphrase"], *vector["passphrase_variants"]])
                params = opened.header.slot.params
                self.assertEqual(opened.header.vault_id, vector["vault_id"])
                self.assertEqual(dict(m=params.memory_kib, t=params.iterations, p=params.lanes), vector["params"])
                for step in vector["steps"]:
                    after = self.opened(step, base64.b64decode(step["file"]), [step["passphrase"]])
                    self.assertEqual(after.header.vault_id, vector["vault_id"])

    def test_invalid_vectors_fail_with_the_stated_error(self):
        for vector in self.vectors["invalid"]:
            with self.subTest(vector["name"]):
                with self.assertRaisesRegex(VaultError, ERRORS[vector["error"]]):
                    codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])

    def test_files_refused_before_the_slot_never_run_argon2(self):
        with patch("src.vault4.keys.Argon2id") as argon:
            for vector in self.vectors["invalid"]:
                if vector["stage"] in ("framing", "header"):
                    with self.subTest(vector["name"]), self.assertRaises(VaultError):
                        codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])
            argon.assert_not_called()

    def test_forged_vectors_are_sealed_with_the_real_key(self):
        # Otherwise these files would be refused for a bad seal and prove nothing about the slot or the payload.
        master_key = bytes.fromhex(self.vectors["valid"][2]["master_key"])
        for vector in self.vectors["invalid"]:
            if vector["stage"] == "payload" or vector["name"].startswith("slot-"):
                with self.subTest(vector["name"]):
                    parts = layout.unpack(base64.b64decode(vector["file"]))
                    key = keys.content_key(master_key, parts.content_salt)
                    self.assertTrue(keys.unseal(key, parts.nonce, parts.ciphertext, parts.aad))
