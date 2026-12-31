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

from src import vault, vault4, vaults
from src.vault import VaultError
from src.vault4 import codec, keys, layout

MASTER = "pelican lantern canyon frost"
NEXT = "cobalt meadow pebble evening"
ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')
OTHER = dict(site="second.invalid", username="demo two", password="sample")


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
        vault.atomic_write(self.path, vaults.fresh([ITEM], MASTER))
        self.held, self.entries = vaults.unlock(self.path, MASTER)

    def add(self, held=None):
        vaults.update(self.path, held or self.held, lambda entries: entries + [vault4.new_entry(**OTHER)])

    def assert_locked(self, held):
        before = self.path.read_bytes(), held.header
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            vaults.read(self.path, held)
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
            vaults.unlock(self.path, NEXT)
        data = self.path.read_bytes()
        self.path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(VaultError, "Cannot authenticate") as damaged:
            vaults.unlock(self.path, MASTER)
        self.assertNotIsInstance(damaged.exception, codec.PassphraseRefused)
        self.path.write_bytes(vault3([ITEM], MASTER))
        with self.assertRaisesRegex(VaultError, "Older vault format"):
            vaults.unlock(self.path, MASTER)
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing"):
            vaults.unlock(self.path, MASTER)

    def test_read_and_update_follow_the_file(self):
        self.assertEqual(vaults.read(self.path, self.held), self.entries)
        self.add()
        self.assertEqual(self.held.header.revision, 2)
        self.assertEqual(texts(vaults.read(self.path, self.held)), [ITEM, OTHER])
        # Another session with the same key that saw only the first revision follows along.
        behind = vaults.Held(self.held.master_key, vaults.unlock(self.path, MASTER)[0].header)
        self.add()
        self.assertEqual(texts(vaults.read(self.path, behind)), [ITEM, OTHER, OTHER])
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
                vaults.update(self.path, self.held, change)
            self.assertEqual(before, (self.path.read_bytes(), self.held.header))
        self.assertEqual(texts(vaults.read(self.path, self.held)), [ITEM])

    def test_an_older_copy_put_back_locks_the_session(self):
        first = self.path.read_bytes()
        self.add()
        self.path.write_bytes(first)
        self.assert_locked(self.held)
        # Unlocking again accepts it: nothing on this device remembers the newer file yet.
        held, entries = vaults.unlock(self.path, MASTER)
        self.assertEqual((held.header.revision, texts(entries)), (1, [ITEM]))

    def test_a_new_passphrase_or_a_new_key_locks_the_session(self):
        opened = codec.open_with_passphrase(self.path.read_bytes(), MASTER)
        self.path.write_bytes(codec.change_passphrase(opened, NEXT))
        self.assert_locked(self.held)
        held = vaults.unlock(self.path, NEXT)[0]
        self.assertEqual(held.master_key, self.held.master_key)
        self.path.write_bytes(codec.rotate(codec.open_with_passphrase(self.path.read_bytes(), NEXT), NEXT))
        self.assert_locked(held)
        self.assertNotEqual(vaults.unlock(self.path, NEXT)[0].master_key, held.master_key)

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
        for use in (lambda: vaults.read(self.path, self.held), self.add):
            with self.assertRaisesRegex(VaultError, "Older vault format") as older:
                use()
            self.assertNotIsInstance(older.exception, vaults.Locked)
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing") as missing:
            vaults.read(self.path, self.held)
        self.assertNotIsInstance(missing.exception, vaults.Locked)
        self.assertTrue(issubclass(vaults.Locked, VaultError))

    def test_a_vault4_file_keeps_its_identity_under_a_new_passphrase(self):
        data = self.path.read_bytes()
        self.assertEqual(vaults.count(data, MASTER), 1)
        count, changed = vaults.successor(data, MASTER, NEXT)
        after = codec.open_with_passphrase(changed, NEXT)
        old = self.held.header
        self.assertEqual((count, after.entries, after.master_key), (1, self.entries, self.held.master_key))
        self.assertEqual((after.header.vault_id, after.header.key_id, after.header.epoch, after.header.revision),
                         (old.vault_id, old.key_id, 1, 2))
        self.assertNotEqual(after.header.slot, old.slot)
        with self.assertRaises(codec.PassphraseRefused):
            codec.open_with_passphrase(changed, MASTER)
        # With rotate the key is replaced too, which is what shuts out the previous passphrase for good.
        count, rotated = vaults.successor(data, MASTER, NEXT, rotate=True)
        after = codec.open_with_passphrase(rotated, NEXT)
        self.assertEqual((count, after.entries), (1, self.entries))
        self.assertEqual((after.header.vault_id, after.header.epoch, after.header.revision), (old.vault_id, 2, 1))
        self.assertNotEqual(after.header.key_id, old.key_id)
        self.assertNotEqual(after.master_key, self.held.master_key)
        for use in (lambda: vaults.count(data, NEXT), lambda: vaults.successor(data, NEXT, MASTER)):
            with self.assertRaises(codec.PassphraseRefused):
                use()

    def test_an_older_file_becomes_a_new_vault(self):
        for records in ([ITEM, OTHER], []):
            data = vault3(records, MASTER)
            self.assertEqual(vaults.count(data, MASTER), len(records))
            count, converted = vaults.successor(data, MASTER, NEXT, rotate=True)
            opened = codec.open_with_passphrase(converted, NEXT)
            self.assertEqual((count, texts(opened.entries)), (len(records), records))
            self.assertEqual((opened.header.epoch, opened.header.revision), (1, 1))
            for use in (lambda: vaults.count(data, NEXT), lambda: vaults.successor(data, NEXT, MASTER)):
                with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                    use()
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            vaults.successor(vault3([dict(ITEM, password="\ud800")], MASTER), MASTER, NEXT)

    def test_records_without_authentication_need_the_confirmed_upgrade(self):
        plain = json.dumps(ITEM).encode() + b"\n"
        for use in (lambda **options: vaults.count(plain, MASTER, **options),
                    lambda **options: vaults.successor(plain, MASTER, NEXT, **options)):
            with self.assertRaisesRegex(VaultError, "Legacy"):
                use()
        self.assertEqual(vaults.count(plain, MASTER, legacy=True), 1)
        count, converted = vaults.successor(plain, MASTER, NEXT, legacy=True)
        self.assertEqual((count, texts(codec.open_with_passphrase(converted, NEXT).entries)), (1, [ITEM]))
        with self.assertRaisesRegex(VaultError, "No readable entries"):
            vaults.successor(b"\n", MASTER, NEXT, legacy=True)


if __name__ == "__main__":
    unittest.main()
