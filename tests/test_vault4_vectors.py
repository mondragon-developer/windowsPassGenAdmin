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


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(PATH.read_text(encoding="utf-8"))

    def opened(self, expected, data, phrases):
        """Open `data` with every phrase and compare it with one vector item or step."""
        for phrase in phrases:
            opened = codec.open_with_passphrase(data, phrase)
            self.assertEqual(opened.entries, expected["entries"])
            self.assertEqual(opened.master_key.hex(), expected["master_key"])
            self.assertEqual((opened.header.key_id, opened.header.revision),
                             (expected["key_id"], expected["revision"]))
        self.assertEqual(vault4.server_auth(opened.master_key).hex(), expected["server_auth"])
        return opened

    def test_committed_file_matches_generator(self):
        built = vault4_vectors.build()
        self.assertEqual(self.vectors, built)
        self.assertEqual(PATH.read_text(encoding="utf-8"), vault4_vectors.render(built))

    def test_shape(self):
        self.assertEqual((self.vectors["format"], self.vectors["version"]), ("VAULT4", 1))
        self.assertEqual([v["name"] for v in self.vectors["valid"]], ["default-params", "unicode", "empty"])
        self.assertEqual([v["name"] for v in self.vectors["invalid"]],
                         ["wrong-passphrase", "ciphertext-bit-flipped", "revision-rewritten", "truncated",
                          "header-length-zero", "vault3-prefix", "header-not-canonical", "memory-too-large",
                          "iterations-too-low"])
        first, second, third = self.vectors["valid"]
        self.assertEqual(first["params"], dict(m=65_536, t=3, p=1))
        self.assertEqual(second["params"], dict(m=19_456, t=2, p=1))
        self.assertEqual(second["passphrase_variants"],
                         ["cancio\u0301n de cuna larga", "\uff43anci\u00f3n\u3000de cuna larga"])
        # Only passphrases are normalized: entry text must come back exactly as it was stored.
        self.assertTrue(any("n\u0303" in entry["password"] for entry in second["entries"]))
        self.assertEqual((third["entries"], third["steps"], third["revision"]), ([], [], 1))
        saved, changed, rotated = first["steps"]
        self.assertEqual([step["op"] for step in first["steps"]], ["save", "change_passphrase", "rotate"])
        self.assertEqual([step["revision"] for step in first["steps"]], [2, 3, 4])
        self.assertEqual(len(saved["entries"]), len(first["entries"]) + 1)
        self.assertEqual((saved["master_key"], saved["key_id"]), (first["master_key"], first["key_id"]))
        self.assertNotEqual(changed["passphrase"], first["passphrase"])
        self.assertEqual((changed["master_key"], changed["key_id"]), (first["master_key"], first["key_id"]))
        self.assertNotEqual(rotated["master_key"], changed["master_key"])
        self.assertNotEqual(rotated["key_id"], changed["key_id"])
        self.assertNotEqual(rotated["server_auth"], changed["server_auth"])

    def test_valid_vectors_open_and_expose_expected_keys(self):
        for vector in self.vectors["valid"]:
            with self.subTest(vector["name"]):
                data = base64.b64decode(vector["file"])
                opened = self.opened(vector, data, [vector["passphrase"], *vector["passphrase_variants"]])
                slot = opened.header.slot
                self.assertEqual(opened.header.vault_id, vector["vault_id"])
                self.assertEqual(dict(m=slot.params.memory_kib, t=slot.params.iterations, p=slot.params.lanes),
                                 vector["params"])
                self.assertEqual(keys.stretch(vector["passphrase"], slot.salt, slot.params).hex(), vector["slot_key"])
                self.assertEqual(keys.derive(opened.master_key, b"content", layout.unpack(data).content_salt).hex(),
                                 vector["content_key"])
                for step in vector["steps"]:
                    after = self.opened(step, base64.b64decode(step["file"]), [step["passphrase"]])
                    self.assertEqual(after.header.vault_id, vector["vault_id"])

    def test_invalid_vectors_fail_with_the_stated_error(self):
        for vector in self.vectors["invalid"]:
            with self.subTest(vector["name"]):
                with self.assertRaisesRegex(VaultError, ERRORS[vector["error"]]):
                    codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])

    def test_rejected_files_never_run_argon2(self):
        with patch("src.vault4.keys.Argon2id") as argon:
            for vector in self.vectors["invalid"]:
                if vector["error"] != "authenticate":
                    with self.subTest(vector["name"]), self.assertRaises(VaultError):
                        codec.open_with_passphrase(base64.b64decode(vector["file"]), vector["passphrase"])
            argon.assert_not_called()
