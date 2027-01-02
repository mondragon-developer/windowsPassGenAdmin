"""The record of the newest file this computer has accepted for each vault. Synthetic data only."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from src import seen, vault
from src.vault import VaultError
from src.vault4 import codec, layout

FIRST = seen.Mark("a1" * 16, "b2" * 16, 1, 3)
SECOND = seen.Mark("c3" * 16, "d4" * 16, 2, 1)


class Record(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.memory = seen.Memory(Path(directory.name).resolve() / seen.NAME)

    def test_nothing_is_known_before_the_first_file(self):
        self.assertIsNone(self.memory.newest(FIRST.vault_id))
        self.assertFalse(self.memory.path.exists())

    def test_what_is_recorded_is_told_back_and_kept_in_a_private_file(self):
        self.memory.record(FIRST)
        self.memory.record(SECOND)
        self.assertEqual((self.memory.newest(FIRST.vault_id), self.memory.newest(SECOND.vault_id)), (FIRST, SECOND))
        self.assertEqual(seen.Memory(self.memory.path).newest(FIRST.vault_id), FIRST)
        self.assertEqual(json.loads(self.memory.path.read_bytes()), {
            FIRST.vault_id: dict(key_id=FIRST.key_id, epoch=1, revision=3),
            SECOND.vault_id: dict(key_id=SECOND.key_id, epoch=2, revision=1)})
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.memory.path.stat().st_mode), 0o600)

    def test_the_record_takes_what_it_is_told_and_writes_only_a_change(self):
        self.memory.record(FIRST)
        older = seen.Mark(FIRST.vault_id, FIRST.key_id, 1, 2)
        self.memory.record(older)  # whether a file may stand is decided before: the record only keeps it
        self.assertEqual(self.memory.newest(FIRST.vault_id), older)
        with patch.object(vault, "atomic_write", side_effect=AssertionError("written again")):
            self.memory.record(older)

    def test_a_header_is_recorded_by_the_four_things_that_are_compared(self):
        header = codec.open_with_passphrase(codec.create([], "pelican lantern canyon frost"),
                                            "pelican lantern canyon frost").header
        self.memory.record(header)
        mark = self.memory.newest(header.vault_id)
        self.assertEqual(mark, seen.Mark(header.vault_id, header.key_id, header.epoch, header.revision))
        self.assertTrue(layout.not_older(header, mark))
        self.assertFalse(layout.not_older(header, seen.Mark(mark.vault_id, mark.key_id, mark.epoch, mark.revision + 1)))

    def test_anything_else_in_its_place_cannot_be_read_and_is_begun_again(self):
        entry = dict(key_id=FIRST.key_id, epoch=1, revision=3)
        others = [b"", b"{", b"[]", b"null", b'"text"', b"\xff\xfe", json.dumps({FIRST.vault_id: []}).encode()]
        others += [json.dumps({FIRST.vault_id: changed}).encode() for changed in (
            {name: value for name, value in entry.items() if name != "revision"}, dict(entry, more=1),
            dict(entry, epoch=0), dict(entry, revision=-1), dict(entry, epoch=True), dict(entry, revision=1.0),
            dict(entry, key_id=5))]
        for other in others:
            with self.subTest(other):
                self.memory.path.write_bytes(other)
                with self.assertRaises(seen.Unreadable) as unreadable:
                    self.memory.newest(FIRST.vault_id)
                self.assertIsInstance(unreadable.exception, VaultError)
                with self.assertRaises(seen.Unreadable):  # it is not written over unless it is told to begin again
                    self.memory.record(SECOND)
                self.assertEqual(self.memory.path.read_bytes(), other)
                self.memory.record(SECOND, anew=True)
                self.assertEqual((self.memory.newest(FIRST.vault_id), self.memory.newest(SECOND.vault_id)), (None, SECOND))

    def test_a_record_the_system_does_not_hand_over_cannot_be_read_and_loses_nothing(self):
        self.memory.record(FIRST)
        with patch.object(vault, "contents", side_effect=PermissionError("denied")):
            with self.assertRaises(seen.Unreadable):
                self.memory.newest(FIRST.vault_id)
            with self.assertRaises(seen.Unreadable):  # withheld for a moment: what it holds of other vaults stays
                self.memory.record(SECOND)
        self.assertEqual((self.memory.newest(FIRST.vault_id), self.memory.newest(SECOND.vault_id)), (FIRST, None))

    def test_a_record_that_cannot_be_written_says_so_and_stays_as_it_was(self):
        self.memory.record(FIRST)
        kept = self.memory.path.read_bytes()
        for error in (OSError("no space left"), VaultError("Could not verify the written file.")):
            with patch.object(vault, "atomic_write", side_effect=error), self.assertRaises(type(error)):
                self.memory.record(SECOND)
            self.assertEqual(self.memory.path.read_bytes(), kept)

    def test_a_folder_or_a_link_in_its_place_cannot_be_read(self):
        self.memory.path.mkdir()
        with self.assertRaises(seen.Unreadable):
            self.memory.newest(FIRST.vault_id)
        self.memory.path.rmdir()
        target = self.memory.path.with_name("elsewhere.json")
        target.write_bytes(b"{}")
        try:
            self.memory.path.symlink_to(target)
        except OSError:
            self.skipTest("this system does not let the test make a link")
        with self.assertRaises(seen.Unreadable):
            self.memory.newest(FIRST.vault_id)


if __name__ == "__main__":
    unittest.main()
