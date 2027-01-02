"""VAULT4 files as an unlocked session uses them. Synthetic data only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet

from src import seen, vault, vault4, vaults
from src.vault import VaultError
from src.vault4 import codec, keys, layout

MASTER = "pelican lantern canyon frost"
NEXT = "cobalt meadow pebble evening"
ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')
OTHER = dict(site="second.invalid", username="demo two", password="sample")
OLDER = ("This file is save 1 of the vault. The last one this computer opened was save 2. "
         "Anything saved after save 1 is not in this file.")


def texts(entries):
    return [{name: entry[name] for name in ("site", "username", "password")} for entry in entries]


def vault3(records, secret):
    """A 1.2.2 file, written here without the app's own writer."""
    salt = os.urandom(16)
    key = Fernet.generate_key()
    wrapping = base64.urlsafe_b64encode(hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, 600_000))
    return b"[VAULT3]" + b"$".join((base64.b64encode(salt), Fernet(wrapping).encrypt(key),
                                     Fernet(key).encrypt(json.dumps(records).encode())))


class Files(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve() / "active.vault"
        self.memory = seen.Memory(self.path.with_name(seen.NAME))
        vault.atomic_write(self.path, vaults.fresh([ITEM], MASTER))
        self.held, self.entries = vaults.unlock(self.path, MASTER, self.memory)

    def add(self, held=None):
        vaults.update(self.path, held or self.held, lambda entries: entries + [vault4.new_entry(**OTHER)], self.memory)

    def count(self, data, passphrase, **options):
        """What a review of this one file answers."""
        review = vaults.Review(self.memory)
        answer = review.count(self.path, data, passphrase, **options)
        review.settle()
        return answer

    def successor(self, data, current, new, **options):
        """What a review of this one file answers, and the bytes it hands out for it."""
        review = vaults.Review(self.memory)
        count = review.successor(self.path, data, current, new, **options)
        [encoded] = review.settle()
        return count, encoded

    def assert_locked(self, held):
        before = self.path.read_bytes(), held.header
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            vaults.read(self.path, held, self.memory)
        with self.assertRaises(vaults.Locked):
            self.add(held)
        self.assertEqual(before, (self.path.read_bytes(), held.header))

    def test_a_fresh_vault_opens_with_its_passphrase_only(self):
        started = int(time.time())
        data = vaults.fresh([ITEM, OTHER], MASTER)
        self.assertTrue(data.startswith(b"[VAULT4]"))
        for secret in (ITEM["password"], "example.invalid", MASTER):
            self.assertNotIn(secret.encode(), data)
        opened = codec.open_with_passphrase(data, MASTER)
        self.assertEqual(texts(opened.entries), [ITEM, OTHER])
        self.assertEqual(len({entry["id"] for entry in opened.entries}), 2)
        for entry in opened.entries:
            self.assertRegex(entry["id"], "^[0-9a-f]{32}$")
            self.assertTrue(started <= entry["updated"] <= int(time.time()))
        self.assertEqual((opened.header.epoch, opened.header.revision), (1, 1))
        self.assertEqual(opened.header.slot.params, vault4.KdfParams())
        self.assertEqual(codec.open_with_passphrase(vaults.fresh([], MASTER), MASTER).entries, [])
        with self.assertRaises(codec.PassphraseRefused):
            codec.open_with_passphrase(data, NEXT)

    def test_fresh_refuses_records_it_cannot_store(self):
        for record in (dict(ITEM, password=""), dict(ITEM, site="\ud800"), dict(ITEM, username=7)):
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                vaults.fresh([ITEM, record], MASTER)
        for secret in ("", None):
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                vaults.fresh([ITEM], secret)

    def test_a_fresh_vault_is_read_back_with_the_passphrase_before_it_is_handed_out(self):
        wrong_records = vaults.fresh([OTHER], MASTER)
        wrong_passphrase = vaults.fresh([ITEM], NEXT)
        with patch.object(codec, "create", return_value=wrong_records), \
                self.assertRaisesRegex(VaultError, "Could not verify conversion"):
            vaults.fresh([ITEM], MASTER)
        with patch.object(codec, "create", return_value=wrong_passphrase), self.assertRaises(VaultError):
            vaults.fresh([ITEM], MASTER)

    def test_unlock_gives_the_key_and_the_header_and_hides_them(self):
        self.assertIsInstance(self.held, vaults.Held)
        self.assertEqual(len(self.held.master_key), 32)
        self.assertEqual(self.held.header, codec.open_with_passphrase(self.path.read_bytes(), MASTER).header)
        self.assertEqual(texts(self.entries), [ITEM])
        for text in (repr(self.held), str(self.held)):
            self.assertNotIn(self.held.master_key.hex(), text)
            self.assertNotIn(str(self.held.master_key), text)

    def test_unlock_says_what_is_wrong_with_a_file(self):
        with self.assertRaises(codec.PassphraseRefused):
            vaults.unlock(self.path, NEXT, self.memory)
        data = self.path.read_bytes()
        self.path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(VaultError, "Cannot authenticate") as damaged:
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertNotIsInstance(damaged.exception, codec.PassphraseRefused)
        self.path.write_bytes(vault3([ITEM], MASTER))
        with self.assertRaisesRegex(VaultError, "Older vault format"):
            vaults.unlock(self.path, MASTER, self.memory)
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing"):
            vaults.unlock(self.path, MASTER, self.memory)

    def test_read_and_update_follow_the_file(self):
        self.assertEqual(vaults.read(self.path, self.held, self.memory), self.entries)
        self.add()
        self.assertEqual(self.held.header.revision, 2)
        self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM, OTHER])
        # Another session with the same key that saw only the first revision follows along.
        behind = vaults.Held(self.held.master_key, vaults.unlock(self.path, MASTER, self.memory)[0].header)
        self.add()
        self.assertEqual(texts(vaults.read(self.path, behind, self.memory)), [ITEM, OTHER, OTHER])
        self.assertEqual((behind.header, self.held.header.revision), (self.held.header, 3))
        opened = codec.open_with_passphrase(self.path.read_bytes(), MASTER)
        self.assertEqual((opened.header, opened.master_key), (self.held.header, self.held.master_key))
        self.assertEqual(opened.entries[0], self.entries[0])  # an entry that was not edited keeps id and time

    def test_a_change_that_fails_leaves_the_file_and_the_session_alone(self):
        before = self.path.read_bytes(), self.held.header

        def refuse(entries):
            raise VaultError("Entry not found.")

        for change, message in ((refuse, "Entry not found"),
                                (lambda entries: entries + [dict(ITEM)], "Invalid entry"),
                                (lambda entries: entries + entries, "Invalid vault"),
                                (lambda entries: "text", "Invalid vault")):
            with self.assertRaisesRegex(VaultError, message):
                vaults.update(self.path, self.held, change, self.memory)
            self.assertEqual(before, (self.path.read_bytes(), self.held.header))
        self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM])

    def older_copy(self):
        """Put the first file back after a second save."""
        first = self.path.read_bytes()
        self.add()
        self.path.write_bytes(first)

    def test_an_older_copy_put_back_locks_the_session(self):
        self.older_copy()
        self.assert_locked(self.held)

    def test_an_older_copy_is_refused_at_unlock_until_the_person_takes_it(self):
        self.older_copy()
        record = self.memory.path.read_bytes()
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertEqual(refused.exception.why, OLDER)
        self.assertEqual(str(refused.exception), OLDER + " Open it with Open File to review it first.")
        self.assertNotIsInstance(refused.exception, (vaults.Locked, codec.PassphraseRefused))
        self.assertEqual(self.memory.path.read_bytes(), record)
        with self.assertRaises(codec.PassphraseRefused):  # who does not have the passphrase is told nothing else
            vaults.unlock(self.path, NEXT, self.memory, accept_older=OLDER)
        # The yes is the reason that was given, handed back. Anything else is not a yes to this file.
        for other in (True, 1, "yes", OLDER + " ", [OLDER], vaults.UNREADABLE):
            with self.assertRaises(vaults.NotNewest) as again:
                vaults.unlock(self.path, MASTER, self.memory, accept_older=other)
            self.assertEqual(again.exception.why, OLDER)
        self.assertEqual(self.memory.path.read_bytes(), record)
        held, entries = vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
        self.assertEqual((held.header.revision, texts(entries)), (1, [ITEM]))
        # From then on it is the newest: it opens without a question and the next save goes on from it.
        held = vaults.unlock(self.path, MASTER, self.memory)[0]
        self.add(held)
        self.assertEqual((held.header.revision, self.memory.newest(held.header.vault_id)), (2, seen.Mark.of(held.header)))

    def test_a_copy_from_before_a_new_key_is_refused_in_its_own_words(self):
        first = self.path.read_bytes()
        self.path.write_bytes(self.successor(first, MASTER, NEXT, rotate=True)[1])
        self.assertEqual(vaults.unlock(self.path, NEXT, self.memory)[0].header.epoch, 2)
        self.path.write_bytes(first)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertEqual(refused.exception.why, "This file comes from before the key of the vault was last replaced, or "
                         "from another copy of the vault. Anything saved since then is not in this file.")
        self.assert_locked(self.held)  # the session that still holds the retired key, and exactly this file

    def test_what_another_session_saved_is_not_lost_to_an_older_copy(self):
        other = vaults.Held(self.held.master_key, self.held.header)  # a second session that read the first file
        self.older_copy()  # the first one saves, and the first file comes back
        self.assert_locked(other)  # the second holds exactly this file, and may still not use it

    def test_the_record_follows_the_file_and_never_runs_ahead(self):
        def mark():
            return self.memory.newest(self.held.header.vault_id)

        self.assertEqual(mark(), seen.Mark.of(self.held.header))
        self.add()
        self.assertEqual((mark().revision, mark()), (2, seen.Mark.of(self.held.header)))
        write = vault.atomic_write

        def without(failing):
            def fail(path, data):
                if Path(path) == failing:
                    raise OSError("no space left")
                write(path, data)
            return patch.object(vault, "atomic_write", side_effect=fail)

        with without(self.path), self.assertRaises(OSError):  # the file was not written: the record stays
            self.add()
        self.assertEqual((mark().revision, self.held.header.revision), (2, 2))
        for use in (self.add, lambda: vaults.read(self.path, self.held, self.memory),
                    lambda: vaults.unlock(self.path, MASTER, self.memory)):
            with without(self.memory.path):  # the record cannot be written: the save is not a failed one for it
                use()
            self.assertEqual((mark().revision, self.held.header.revision), (2, 3))
        withheld = patch.object(seen.Memory, "record", side_effect=seen.Unreadable("withheld for a moment"))
        with withheld:  # nor when the record cannot be read at that moment
            self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM, OTHER, OTHER])
        self.assertEqual(mark().revision, 2)
        # The record is behind the file, never ahead of it, and the next file accepted moves it on.
        self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM, OTHER, OTHER])
        self.assertEqual((mark().revision, mark()), (3, seen.Mark.of(self.held.header)))

    def test_an_older_copy_is_not_handed_out_when_taking_it_cannot_be_recorded(self):
        other = self.path.with_name("other.vault")
        vault.atomic_write(other, vaults.fresh([OTHER], MASTER))
        vaults.unlock(other, MASTER, self.memory)  # the record holds another vault too
        self.older_copy()
        record = self.memory.path.read_bytes()
        # Whether the system refuses the write or the written file does not read back, the answer names the
        # file that stands in the way. It is not the refusal that asks again.
        for failure in (OSError("no space left"), vault.VaultError("Could not verify the written file.")):
            with patch.object(vault, "atomic_write", side_effect=failure), \
                    self.assertRaises(vault.VaultError) as refused:
                vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
            self.assertEqual(str(refused.exception), "This computer's record of the vaults it has opened cannot be "
                             f"written, so this copy is not taken. Check {self.memory.path}.")
            self.assertNotIsInstance(refused.exception, vaults.NotNewest)
        # The record could be read when the file was compared and is withheld when the yes is to be kept:
        # it is not begun again, which would drop the other vault from it.
        read = vault.contents
        reads = []

        def withheld(path):
            reads.append(Path(path))
            if reads.count(self.memory.path) == 2:
                raise PermissionError("held by another program")
            return read(path)

        with patch.object(vault, "contents", side_effect=withheld), self.assertRaises(seen.Unreadable):
            vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
        self.assertEqual((self.memory.path.read_bytes(), reads.count(self.memory.path)), (record, 2))
        self.assert_locked(self.held)

    def test_a_record_that_cannot_be_read_refuses_until_the_person_takes_the_file(self):
        for damage in (b"not the record", b"[]", b'{"a": 1}', b"\xff"):
            with self.subTest(damage):
                self.memory.path.write_bytes(damage)
                with self.assertRaises(vaults.NotNewest) as refused:
                    vaults.unlock(self.path, MASTER, self.memory)
                self.assertEqual(refused.exception.why, "This computer's record of the vaults it has opened cannot be "
                                 "read, so it cannot tell whether this file is the newest one.")
                self.assert_locked(self.held)
                with self.assertRaises(vaults.NotNewest):  # a yes to an older save is not a yes to this
                    vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
                self.assertEqual(self.memory.path.read_bytes(), damage)
                held = vaults.unlock(self.path, MASTER, self.memory, accept_older=refused.exception.why)[0]
                self.assertEqual(self.memory.newest(held.header.vault_id), seen.Mark.of(held.header))
                self.assertEqual(vaults.read(self.path, self.held, self.memory), self.entries)

    def test_a_review_refuses_an_older_copy_names_it_and_remembers_nothing(self):
        reviews = (lambda data: self.count(data, MASTER),
                   lambda data: self.successor(data, MASTER, NEXT),
                   lambda data: self.successor(data, MASTER, NEXT, rotate=True))
        # The newest file, and one that is newer than the record, are reviewed and the record stays where it was.
        newest = self.path.read_bytes()
        newer = codec.save(codec.open_with_passphrase(newest, MASTER), self.entries)
        record = self.memory.path.read_bytes()
        for review in reviews:
            for data in (newest, newer):
                review(data)
        self.assertEqual(self.memory.path.read_bytes(), record)
        self.older_copy()
        record = self.memory.path.read_bytes()
        for review in reviews:
            with self.assertRaises(vaults.NotNewest) as refused:
                review(self.path.read_bytes())
            self.assertEqual(str(refused.exception), f"{self.path}: {OLDER} Open it with Open File to review it first.")
            self.assertEqual(refused.exception.why, OLDER)
        self.assertEqual(self.memory.path.read_bytes(), record)

    def test_an_older_copy_passes_a_review_only_beside_the_newest_file_of_its_vault(self):
        stale = self.path.read_bytes()  # save 1, as a vault moved by copying leaves it behind
        self.add()
        newest = self.path.read_bytes()  # save 2, the newest this computer has accepted
        unknown = vaults.fresh([OTHER], MASTER)  # another vault, which the record does not know
        record = self.memory.path.read_bytes()

        def review(files, **options):
            review = vaults.Review(self.memory)
            answers = [review.successor(f"file {number}", data, MASTER, NEXT, **options)
                       for number, data in enumerate(files, 1)]
            self.assertEqual(len(review.settle()), len(files))
            return answers

        for rotate in (False, True):
            self.assertEqual(review([newest, stale], rotate=rotate), [2, 1])
            self.assertEqual(review([stale, unknown, newest], rotate=rotate), [1, 1, 2])
            # Alone, twice, or beside the newest file of another vault, the older copy is refused by name.
            for files, named in (([stale], "file 1"), ([stale, stale], "file 1"), ([unknown, stale], "file 2")):
                with self.assertRaises(vaults.NotNewest) as refused:
                    review(files, rotate=rotate)
                self.assertEqual(str(refused.exception), f"{named}: {OLDER} Open it with Open File to review it first.")
        self.assertEqual(self.memory.path.read_bytes(), record)

    def left_behind(self, rotate):
        """A vault moved by copying, then a change of passphrase over both files. Returns the file left behind."""
        left = self.path.with_name("left.vault")
        left.write_bytes(self.path.read_bytes())  # save 1 stays under another name
        self.add()  # and the vault itself goes on to save 2
        review = vaults.Review(self.memory)
        files = [(left, left.read_bytes()), (self.path, self.path.read_bytes())]
        for path, data in files:
            review.successor(path, data, MASTER, NEXT, rotate=rotate)
        record = self.memory.path.read_bytes()
        for (path, _), data in zip(files, review.settle(), strict=True):
            path.write_bytes(data)
        self.assertEqual(self.memory.path.read_bytes(), record)  # the review itself moved nothing
        review.written()
        return left

    def test_a_change_that_is_written_leaves_the_copy_that_was_let_through_an_older_copy(self):
        left = self.left_behind(rotate=False)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(left, NEXT, self.memory)
        self.assertEqual(refused.exception.why, "This file is save 2 of the vault. The last one this computer opened "
                         "was save 3. Anything saved after save 2 is not in this file.")
        held, entries = vaults.unlock(self.path, NEXT, self.memory)
        self.assertEqual((texts(entries), self.memory.newest(held.header.vault_id)), ([ITEM, OTHER], seen.Mark.of(held.header)))

    def test_with_a_new_key_the_complete_file_is_not_taken_for_the_old_one(self):
        left = self.left_behind(rotate=True)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(left, NEXT, self.memory)
        self.assertEqual(refused.exception.why, "This file comes from before the key of the vault was last replaced, or "
                         "from another copy of the vault. Anything saved since then is not in this file.")
        held, entries = vaults.unlock(self.path, NEXT, self.memory)
        self.assertEqual((texts(entries), held.header.epoch, self.memory.newest(held.header.vault_id)),
                         ([ITEM, OTHER], 2, seen.Mark.of(held.header)))

    def test_the_record_follows_the_newest_file_of_a_vault_whatever_the_order(self):
        first = self.path.read_bytes()
        self.add()
        second = self.path.read_bytes()
        # The newer file wins wherever it stands. Of two that are the same, the first one met does: with a
        # new key each becomes a copy of its own, and the first is the active vault when it is among them.
        cases = (([first, second], False, 1), ([second, first], False, 0), ([first, second], True, 1),
                 ([second, first], True, 0), ([second, second], True, 0))
        for number, (files, rotate, winner) in enumerate(cases):
            memory = seen.Memory(self.path.with_name(f"unknown-{number}.json"))  # a computer that knows no vault
            review = vaults.Review(memory)
            for data in files:
                review.successor("a file", data, MASTER, NEXT, rotate=rotate)
            rewritten = review.settle()
            self.assertFalse(memory.path.exists())
            review.written()
            became = codec.open_with_passphrase(rewritten[winner], NEXT).header
            self.assertEqual(memory.newest(became.vault_id), seen.Mark.of(became))

    def test_a_review_that_wrote_nothing_or_cannot_write_the_record_moves_nothing(self):
        record = self.memory.path.read_bytes()
        review = vaults.Review(self.memory)
        self.assertEqual(review.count(self.path, self.path.read_bytes(), MASTER), 1)
        self.assertEqual(review.settle(), [])  # a plan counts and rewrites nothing
        review.written()  # so there is nothing to follow
        self.assertEqual(self.memory.path.read_bytes(), record)
        review = vaults.Review(self.memory)
        review.successor(self.path, self.path.read_bytes(), MASTER, NEXT)
        with patch.object(vault, "atomic_write", side_effect=OSError("no space left")):
            review.written()  # the files are written by then: the change is not a failed one for it
        self.assertEqual(self.memory.path.read_bytes(), record)

    def test_a_review_cannot_tell_without_the_record(self):
        self.memory.path.write_bytes(b"not the record")
        review = vaults.Review(self.memory)
        self.assertEqual([review.count(name, self.path.read_bytes(), MASTER) for name in ("first", "second")], [1, 1])
        with self.assertRaises(vaults.NotNewest) as refused:
            review.settle()
        self.assertEqual(str(refused.exception), "first: This computer's record of the vaults it has opened cannot be "
                         "read, so it cannot tell whether this file is the newest one. Open it with Open File to "
                         "review it first.")
        self.assertEqual(self.memory.path.read_bytes(), b"not the record")

    def test_a_passphrase_asked_again_compares_and_remembers_nothing(self):
        newest = self.path.read_bytes()
        record = self.memory.path.read_bytes()
        self.path.write_bytes(codec.save(codec.open_with_passphrase(newest, MASTER), self.entries))
        vaults.confirm(self.path, MASTER, self.memory)  # newer than the record: confirmed, and not taken in
        self.assertEqual(self.memory.path.read_bytes(), record)
        with self.assertRaises(codec.PassphraseRefused):
            vaults.confirm(self.path, NEXT, self.memory)
        self.path.write_bytes(newest)
        self.older_copy()
        record = self.memory.path.read_bytes()
        with self.assertRaises(codec.PassphraseRefused):  # who does not have the passphrase is told nothing else
            vaults.confirm(self.path, NEXT, self.memory)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.confirm(self.path, MASTER, self.memory)
        self.assertEqual((refused.exception.why, self.memory.path.read_bytes()), (OLDER, record))
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing"):
            vaults.confirm(self.path, MASTER, self.memory)

    def test_opens_compares_nothing_and_remembers_nothing(self):
        self.older_copy()
        record = self.memory.path.read_bytes()
        vaults.opens(self.path, MASTER)
        with self.assertRaises(codec.PassphraseRefused):
            vaults.opens(self.path, NEXT)
        self.assertEqual(self.memory.path.read_bytes(), record)

    def test_each_vault_has_its_own_place_in_the_record(self):
        other = self.path.with_name("other.vault")
        vault.atomic_write(other, vaults.fresh([OTHER], MASTER))
        held = vaults.unlock(other, MASTER, self.memory)[0]
        self.older_copy()
        with self.assertRaises(vaults.NotNewest):
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertEqual(texts(vaults.read(other, held, self.memory)), [OTHER])

    def test_a_new_passphrase_or_a_new_key_locks_the_session(self):
        opened = codec.open_with_passphrase(self.path.read_bytes(), MASTER)
        self.path.write_bytes(codec.change_passphrase(opened, NEXT))
        self.assert_locked(self.held)
        held = vaults.unlock(self.path, NEXT, self.memory)[0]
        self.assertEqual(held.master_key, self.held.master_key)
        self.path.write_bytes(codec.rotate(codec.open_with_passphrase(self.path.read_bytes(), NEXT), NEXT))
        self.assert_locked(held)
        self.assertNotEqual(vaults.unlock(self.path, NEXT, self.memory)[0].master_key, held.master_key)

    def test_a_header_rewritten_by_someone_who_holds_the_key_locks_the_session(self):
        parts = layout.unpack(self.path.read_bytes())
        payload = keys.unseal(keys.content_key(self.held.master_key, parts.content_salt), parts.nonce,
                              parts.ciphertext, parts.aad)
        for claim in (dict(epoch=2), dict(key_id="ef" * 16), dict(vault_id="ef" * 16)):
            header = json.dumps(dict(json.loads(parts.header), **claim), sort_keys=True,
                                separators=(",", ":")).encode("ascii")
            salt, nonce = os.urandom(32), os.urandom(12)
            sealed = keys.seal(keys.content_key(self.held.master_key, salt), nonce, payload, layout.aad(header))
            self.path.write_bytes(layout.pack(layout.Parts(header, salt, nonce, sealed)))
            self.assertEqual(codec.open_with_key(self.path.read_bytes(), self.held.master_key).entries, self.entries)
            self.assert_locked(self.held)

    def test_another_file_in_its_place_locks_or_is_reported(self):
        good = self.path.read_bytes()
        for other in (vaults.fresh([ITEM], MASTER), good[:-1] + bytes([good[-1] ^ 1]), b"[VAULT4]garbage"):
            self.path.write_bytes(other)
            self.assert_locked(self.held)
        self.path.write_bytes(vault3([ITEM], MASTER))
        for use in (lambda: vaults.read(self.path, self.held, self.memory), self.add):
            with self.assertRaisesRegex(VaultError, "Older vault format") as older:
                use()
            self.assertNotIsInstance(older.exception, vaults.Locked)
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing") as missing:
            vaults.read(self.path, self.held, self.memory)
        self.assertNotIsInstance(missing.exception, vaults.Locked)
        self.assertTrue(issubclass(vaults.Locked, VaultError))

    def test_a_vault4_file_keeps_its_identity_under_a_new_passphrase(self):
        data = self.path.read_bytes()
        self.assertEqual(self.count(data, MASTER), 1)
        count, changed = self.successor(data, MASTER, NEXT)
        after = codec.open_with_passphrase(changed, NEXT)
        old = self.held.header
        self.assertEqual((count, after.entries, after.master_key), (1, self.entries, self.held.master_key))
        self.assertEqual((after.header.vault_id, after.header.key_id, after.header.epoch, after.header.revision),
                         (old.vault_id, old.key_id, 1, 2))
        self.assertNotEqual(after.header.slot, old.slot)
        with self.assertRaises(codec.PassphraseRefused):
            codec.open_with_passphrase(changed, MASTER)
        # With rotate the key is replaced too, which is what shuts out the previous passphrase for good.
        count, rotated = self.successor(data, MASTER, NEXT, rotate=True)
        after = codec.open_with_passphrase(rotated, NEXT)
        self.assertEqual((count, after.entries), (1, self.entries))
        self.assertEqual((after.header.vault_id, after.header.epoch, after.header.revision), (old.vault_id, 2, 1))
        self.assertNotEqual(after.header.key_id, old.key_id)
        self.assertNotEqual(after.master_key, self.held.master_key)
        for use in (lambda: self.count(data, NEXT), lambda: self.successor(data, NEXT, MASTER)):
            with self.assertRaises(codec.PassphraseRefused):
                use()

    def test_an_older_file_becomes_a_new_vault(self):
        for records in ([ITEM, OTHER], []):
            data = vault3(records, MASTER)
            self.assertEqual(self.count(data, MASTER), len(records))
            count, converted = self.successor(data, MASTER, NEXT, rotate=True)
            opened = codec.open_with_passphrase(converted, NEXT)
            self.assertEqual((count, texts(opened.entries)), (len(records), records))
            self.assertEqual((opened.header.epoch, opened.header.revision), (1, 1))
            for use in (lambda: self.count(data, NEXT), lambda: self.successor(data, NEXT, MASTER)):
                with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                    use()
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            self.successor(vault3([dict(ITEM, password="\ud800")], MASTER), MASTER, NEXT)

    def test_records_without_authentication_need_the_confirmed_upgrade(self):
        plain = json.dumps(ITEM).encode() + b"\n"
        for use in (lambda **options: self.count(plain, MASTER, **options),
                    lambda **options: self.successor(plain, MASTER, NEXT, **options)):
            with self.assertRaisesRegex(VaultError, "Legacy"):
                use()
        self.assertEqual(self.count(plain, MASTER, legacy=True), 1)
        count, converted = self.successor(plain, MASTER, NEXT, legacy=True)
        self.assertEqual((count, texts(codec.open_with_passphrase(converted, NEXT).entries)), (1, [ITEM]))
        with self.assertRaisesRegex(VaultError, "No readable entries"):
            self.successor(b"\n", MASTER, NEXT, legacy=True)


if __name__ == "__main__":
    unittest.main()
